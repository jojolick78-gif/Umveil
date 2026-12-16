using Microsoft.Win32;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Input;
using Umveil.Core.Models;
using Umveil.Core.Services;

namespace Umveil.App;

public partial class MainWindow : Window
{
    private readonly FileAnalyzer _analyzer = new();
    private readonly DotNetDecompiler _dotNetDecompiler = new();
    private string? _currentSha256;
    private string? _currentFilePath;
    private string? _decompiledCode;
    private bool _currentFileIsManaged;
    private int _fileSelectionVersion;

    public MainWindow()
    {
        InitializeComponent();
        SectionsGrid.ItemsSource = Array.Empty<PeSectionInfo>();
        ImportsGrid.ItemsSource = Array.Empty<PeImportInfo>();
        ExportsGrid.ItemsSource = Array.Empty<PeExportInfo>();
        ApiIndicatorsGrid.ItemsSource = Array.Empty<PeApiIndicator>();
        NotesList.ItemsSource = new[] { "Выбери файл. Umveil начнёт с анализа сигнатуры и метаданных без запуска программы." };
        DecompileButton.IsEnabled = false;
        SaveDecompiledButton.IsEnabled = false;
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
        // Every new selection invalidates results from earlier async operations.
        int selectionVersion = ++_fileSelectionVersion;
        SetBusy(true);
        StatusText.Text = "Анализируется файл…";
        FileNameText.Text = Path.GetFileName(path);
        FilePathText.Text = path;
        FormatText.Text = "Чтение файла…";
        SizeText.Text = "—";
        ConfidenceText.Text = "—";
        ArchitectureText.Text = "—";
        RuntimeText.Text = "—";
        SubsystemText.Text = "—";
        HashText.Text = "—";
        EntryPointText.Text = "—";
        ModifiedText.Text = "—";
        SectionsGrid.ItemsSource = Array.Empty<PeSectionInfo>();
        ImportsGrid.ItemsSource = Array.Empty<PeImportInfo>();
        ExportsGrid.ItemsSource = Array.Empty<PeExportInfo>();
        ApiIndicatorsGrid.ItemsSource = Array.Empty<PeApiIndicator>();
        NotesList.ItemsSource = new[] { "Анализируется новый файл. Предыдущие результаты очищены." };
        _currentFilePath = null;
        _currentFileIsManaged = false;
        _currentSha256 = null;
        _decompiledCode = null;
        DecompiledCodeText.Clear();
        DecompileStatusText.Text = "Сначала выбери управляемую .NET-сборку.";
        DecompileButton.IsEnabled = false;
        SaveDecompiledButton.IsEnabled = false;

        try
        {
            AnalysisResult result = await _analyzer.AnalyzeAsync(path);
            if (selectionVersion != _fileSelectionVersion)
                return;

            _currentFilePath = result.FullPath;
            _currentFileIsManaged = result.IsManaged == true;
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
            ImportsGrid.ItemsSource = result.Imports;
            ExportsGrid.ItemsSource = result.Exports;
            ApiIndicatorsGrid.ItemsSource = result.ApiIndicators;
            NotesList.ItemsSource = result.Notes;

            DecompileButton.IsEnabled = _currentFileIsManaged;
            DecompileStatusText.Text = _currentFileIsManaged
                ? "Обнаружена CLR Directory. Можно восстановить C#-представление .NET-сборки."
                : "Декомпиляция C# доступна только для обнаруженных управляемых .NET-сборок.";

            StatusText.Text = "Анализ завершён · файл не запускался";
        }
        catch (UnauthorizedAccessException)
        {
            if (selectionVersion != _fileSelectionVersion)
                return;

            StatusText.Text = "Нет доступа к файлу";
            MessageBox.Show(this, "У приложения нет разрешения на чтение выбранного файла.",
                "Ошибка доступа", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        catch (Exception exception)
        {
            if (selectionVersion != _fileSelectionVersion)
                return;

            StatusText.Text = "Не удалось выполнить анализ";
            MessageBox.Show(this, exception.Message, "Ошибка анализа",
                MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            if (selectionVersion == _fileSelectionVersion)
                SetBusy(false);
        }
    }

    private async void DecompileButton_Click(object sender, RoutedEventArgs e)
    {
        if (!_currentFileIsManaged || string.IsNullOrWhiteSpace(_currentFilePath))
            return;

        int selectionVersion = _fileSelectionVersion;
        string targetPath = _currentFilePath;

        SetBusy(true);
        DecompileButton.IsEnabled = false;
        SaveDecompiledButton.IsEnabled = false;
        DecompileStatusText.Text = "Декомпиляция выполняется…";
        StatusText.Text = "ILSpy анализирует метаданные и IL…";

        try
        {
            string source = await _dotNetDecompiler.DecompileAsync(targetPath);
            if (selectionVersion != _fileSelectionVersion ||
                !string.Equals(_currentFilePath, targetPath, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            _decompiledCode = source;
            DecompiledCodeText.Text = source;
            SaveDecompiledButton.IsEnabled = true;
            DecompileStatusText.Text = $"Готово · {source.Length:N0} символов C#";
            StatusText.Text = "Декомпиляция завершена · исходная программа не запускалась";
        }
        catch (Exception exception)
        {
            if (selectionVersion != _fileSelectionVersion)
                return;

            _decompiledCode = null;
            DecompiledCodeText.Clear();
            DecompileStatusText.Text = "Не удалось декомпилировать эту сборку.";
            StatusText.Text = "Ошибка декомпиляции";
            MessageBox.Show(this,
                $"Не удалось восстановить C#-код. Сборка может быть повреждена, неподдерживаема или иметь отсутствующие зависимости.\n\n{exception.Message}",
                "Ошибка декомпиляции", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        finally
        {
            if (selectionVersion == _fileSelectionVersion)
            {
                DecompileButton.IsEnabled = _currentFileIsManaged;
                SetBusy(false);
            }
        }
    }

    private async void SaveDecompiledButton_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(_decompiledCode))
            return;

        int selectionVersion = _fileSelectionVersion;
        string sourceCode = _decompiledCode;
        string? sourceFilePath = _currentFilePath;
        string suggestedName = string.IsNullOrWhiteSpace(sourceFilePath)
            ? "decompiled.cs"
            : $"{Path.GetFileNameWithoutExtension(sourceFilePath)}.decompiled.cs";

        var dialog = new SaveFileDialog
        {
            Title = "Сохранить декомпилированный C#",
            FileName = suggestedName,
            Filter = "C# source (*.cs)|*.cs|Text file (*.txt)|*.txt",
            AddExtension = true,
            DefaultExt = ".cs"
        };

        if (dialog.ShowDialog(this) != true)
            return;

        try
        {
            await File.WriteAllTextAsync(dialog.FileName, sourceCode, new UTF8Encoding(false));
            if (selectionVersion != _fileSelectionVersion)
                return;

            DecompileStatusText.Text = $"Сохранено: {dialog.FileName}";
            StatusText.Text = "Исходный код сохранён";
        }
        catch (Exception exception)
        {
            if (selectionVersion != _fileSelectionVersion)
                return;

            MessageBox.Show(this, exception.Message, "Ошибка сохранения",
                MessageBoxButton.OK, MessageBoxImage.Error);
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
