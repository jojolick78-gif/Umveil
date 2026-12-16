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
    private readonly NativeDisassembler _nativeDisassembler = new();
    private string? _currentSha256;
    private string? _currentFilePath;
    private string? _decompiledCode;
    private string? _nativeDisassembly;
    private AnalysisResult? _currentAnalysisResult;
    private bool _currentFileIsManaged;
    private bool _currentFileIsNativeDisassemblable;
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
        NativeDisassembleButton.IsEnabled = false;
        SaveNativeDisassemblyButton.IsEnabled = false;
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
        _currentFileIsNativeDisassemblable = false;
        _currentAnalysisResult = null;
        _currentSha256 = null;
        _decompiledCode = null;
        _nativeDisassembly = null;
        DecompiledCodeText.Clear();
        NativeDisassemblyText.Clear();
        DecompileStatusText.Text = "Сначала выбери управляемую .NET-сборку.";
        NativeDisassemblyStatusText.Text = "Для нативных Windows PE x86/x64. Это дизассемблирование, а не восстановление исходников C/C++.";
        DecompileButton.IsEnabled = false;
        SaveDecompiledButton.IsEnabled = false;
        NativeDisassembleButton.IsEnabled = false;
        SaveNativeDisassemblyButton.IsEnabled = false;

        try
        {
            AnalysisResult result = await _analyzer.AnalyzeAsync(path);
            if (selectionVersion != _fileSelectionVersion)
                return;

            _currentFilePath = result.FullPath;
            _currentAnalysisResult = result;
            _currentFileIsManaged = result.IsManaged == true;
            _currentFileIsNativeDisassemblable =
                result.DetectedFormat == "Windows Portable Executable (PE)" &&
                result.IsManaged == false &&
                (result.Architecture == "x64 (64-bit)" || result.Architecture == "x86 (32-bit)");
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
                : _currentFileIsNativeDisassemblable
                    ? "Это нативный x86/x64 PE. ILSpy неприменим; используй нативный дизассемблер ниже."
                    : "Декомпиляция C# доступна только для обнаруженных управляемых .NET-сборок.";

            NativeDisassembleButton.IsEnabled = _currentFileIsNativeDisassemblable;
            NativeDisassemblyStatusText.Text = _currentFileIsNativeDisassemblable
                ? "Нативный PE распознан. Можно вывести инструкции точки входа и экспортированных функций."
                : "Поддерживаются только нативные Windows PE x86/x64.";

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


    private async void NativeDisassembleButton_Click(object sender, RoutedEventArgs e)
    {
        if (!_currentFileIsNativeDisassemblable ||
            string.IsNullOrWhiteSpace(_currentFilePath) ||
            _currentAnalysisResult is null)
        {
            return;
        }

        int selectionVersion = _fileSelectionVersion;
        string targetPath = _currentFilePath;
        AnalysisResult analysis = _currentAnalysisResult;

        SetBusy(true);
        NativeDisassembleButton.IsEnabled = false;
        SaveNativeDisassemblyButton.IsEnabled = false;
        NativeDisassemblyText.Clear();
        NativeDisassemblyStatusText.Text = "Чтение исполняемых секций и декодирование инструкций…";
        StatusText.Text = "Нативный дизассемблер анализирует PE-байты…";

        try
        {
            string listing = await _nativeDisassembler.DisassembleAsync(targetPath, analysis);
            if (selectionVersion != _fileSelectionVersion ||
                !string.Equals(_currentFilePath, targetPath, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            _nativeDisassembly = listing;
            NativeDisassemblyText.Text = listing;
            SaveNativeDisassemblyButton.IsEnabled = true;
            NativeDisassemblyStatusText.Text = $"Готово · {listing.Length:N0} символов ASM";
            StatusText.Text = "Дизассемблирование завершено · файл не запускался";
        }
        catch (Exception exception)
        {
            if (selectionVersion != _fileSelectionVersion)
                return;

            _nativeDisassembly = null;
            NativeDisassemblyText.Clear();
            NativeDisassemblyStatusText.Text = "Не удалось дизассемблировать выбранный PE.";
            StatusText.Text = "Ошибка нативного дизассемблирования";
            MessageBox.Show(this,
                $"Не удалось прочитать нативный машинный код. Возможно, у файла нет доступных исполняемых секций или он повреждён.\n\n{exception.Message}",
                "Ошибка дизассемблирования", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        finally
        {
            if (selectionVersion == _fileSelectionVersion)
            {
                NativeDisassembleButton.IsEnabled = _currentFileIsNativeDisassemblable;
                SetBusy(false);
            }
        }
    }

    private async void SaveNativeDisassemblyButton_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(_nativeDisassembly))
            return;

        int selectionVersion = _fileSelectionVersion;
        string assemblyListing = _nativeDisassembly;
        string? sourceFilePath = _currentFilePath;
        string suggestedName = string.IsNullOrWhiteSpace(sourceFilePath)
            ? "disassembly.asm"
            : $"{Path.GetFileNameWithoutExtension(sourceFilePath)}.asm";

        var dialog = new SaveFileDialog
        {
            Title = "Сохранить дизассемблированный код",
            FileName = suggestedName,
            Filter = "Assembly listing (*.asm)|*.asm|Text file (*.txt)|*.txt",
            AddExtension = true,
            DefaultExt = ".asm"
        };

        if (dialog.ShowDialog(this) != true)
            return;

        try
        {
            await File.WriteAllTextAsync(dialog.FileName, assemblyListing, new UTF8Encoding(false));
            if (selectionVersion != _fileSelectionVersion)
                return;

            NativeDisassemblyStatusText.Text = $"Сохранено: {dialog.FileName}";
            StatusText.Text = "Листинг ASM сохранён";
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
