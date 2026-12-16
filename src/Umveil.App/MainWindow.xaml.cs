using Microsoft.Win32;
using System.Windows;
using System.Windows.Input;
using Umveil.Core.Models;
using Umveil.Core.Services;

namespace Umveil.App;

public partial class MainWindow : Window
{
    private readonly FileAnalyzer _analyzer = new();
    private string? _currentSha256;

    public MainWindow()
    {
        InitializeComponent();
        SectionsGrid.ItemsSource = Array.Empty<PeSectionInfo>();
        NotesList.ItemsSource = new[] { "Выбери файл. Umveil начнёт с анализа сигнатуры и метаданных без запуска программы." };
    }

    private async void OpenFile_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = "Выбрать файл для анализа",
            Filter = "Все файлы (*.*)|*.*",
            CheckFileExists = true,
            Multiselect = false
        };

        if (dialog.ShowDialog(this) == true)
            await AnalyzeFileAsync(dialog.FileName);
    }

    private async void Window_Drop(object sender, DragEventArgs e)
    {
        await HandleDropAsync(e);
    }

    private async void DropZone_Drop(object sender, DragEventArgs e)
    {
        await HandleDropAsync(e);
    }

    private async Task HandleDropAsync(DragEventArgs e)
    {
        if (!e.Data.GetDataPresent(DataFormats.FileDrop))
            return;

        e.Handled = true;
        if (e.Data.GetData(DataFormats.FileDrop) is string[] files && files.Length > 0)
            await AnalyzeFileAsync(files[0]);
    }

    private async Task AnalyzeFileAsync(string path)
    {
        SetBusy(true);
        StatusText.Text = "Анализируется файл…";

        try
        {
            AnalysisResult result = await _analyzer.AnalyzeAsync(path);

            _currentSha256 = result.Sha256;
            FileNameText.Text = result.FileName;
            FilePathText.Text = result.FullPath;
            FormatText.Text = result.DetectedFormat;
            SizeText.Text = FormatSize(result.SizeBytes);
            ConfidenceText.Text = result.FormatConfidence;
            ArchitectureText.Text = result.Architecture ?? "Не определена";
            RuntimeText.Text = result.RuntimeOrLanguage ?? "Не определён";
            SubsystemText.Text = result.Subsystem ?? "—";
            HashText.Text = result.Sha256;
            EntryPointText.Text = result.EntryPointRva is uint rva ? $"0x{rva:X8}" : "—";
            ModifiedText.Text = result.LastWriteTimeUtc.ToString("yyyy-MM-dd HH:mm:ss");
            SectionsGrid.ItemsSource = result.Sections;
            NotesList.ItemsSource = result.Notes;

            StatusText.Text = "Анализ завершён · файл не запускался";
        }
        catch (UnauthorizedAccessException)
        {
            StatusText.Text = "Нет доступа к файлу";
            MessageBox.Show(this, "У приложения нет разрешения на чтение выбранного файла.",
                "Ошибка доступа", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        catch (Exception exception)
        {
            StatusText.Text = "Не удалось выполнить анализ";
            MessageBox.Show(this, exception.Message, "Ошибка анализа",
                MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            SetBusy(false);
        }
    }

    private void CopyHash_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(_currentSha256))
        {
            StatusText.Text = "Сначала выбери файл для анализа";
            return;
        }

        try
        {
            Clipboard.SetText(_currentSha256);
            StatusText.Text = "SHA-256 скопирован";
        }
        catch (Exception exception)
        {
            StatusText.Text = $"Не удалось скопировать хеш: {exception.Message}";
        }
    }

    private void SetBusy(bool isBusy)
    {
        Mouse.OverrideCursor = isBusy ? Cursors.Wait : null;
    }

    private static string FormatSize(long bytes)
    {
        string[] units = ["B", "KB", "MB", "GB", "TB"];
        double size = bytes;
        int unit = 0;

        while (size >= 1024 && unit < units.Length - 1)
        {
            size /= 1024;
            unit++;
        }

        return $"{size:0.##} {units[unit]}";
    }
}
