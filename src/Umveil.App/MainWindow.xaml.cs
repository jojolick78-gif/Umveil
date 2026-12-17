using Microsoft.Win32;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using Umveil.Core.Models;
using Umveil.Core.Services;

namespace Umveil.App;

public partial class MainWindow : Window
{
    private readonly FileAnalyzer _analyzer = new();
    private readonly DotNetDecompiler _dotNetDecompiler = new();
    private readonly NativeDisassembler _nativeDisassembler = new();
    private readonly ReportExporter _reportExporter = new();
    private readonly Button[] _navigationButtons;
    private string _languageCode = "en";
    private string? _currentSha256;
    private string? _currentFilePath;
    private DecompiledArtifact? _decompiledArtifact;
    private string? _nativeDisassembly;
    private AnalysisResult? _currentAnalysisResult;
    private bool _currentFileIsManaged;
    private bool _currentFileIsNativeDisassemblable;
    private bool _isInitializing = true;
    private int _fileSelectionVersion;

    private static string SettingsPath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Umveil", "settings.json");

    public MainWindow()
    {
        InitializeComponent();
        UpdateFormatPanels(null);

        _navigationButtons =
        [
            OverviewNavButton,
            StructureNavButton,
            ApiNavButton,
            ManagedNavButton,
            NativeNavButton,
            SourceNavButton,
            ArchiveNavButton,
            ReportsNavButton,
            TerminalNavButton,
            SettingsNavButton
        ];

        SectionsGrid.ItemsSource = Array.Empty<PeSectionInfo>();
        ImportsGrid.ItemsSource = Array.Empty<PeImportInfo>();
        ExportsGrid.ItemsSource = Array.Empty<PeExportInfo>();
        ApiIndicatorsGrid.ItemsSource = Array.Empty<PeApiIndicator>();
        PeSecurityFindingsGrid.ItemsSource = Array.Empty<PeSecurityFinding>();
        ElfSectionsGrid.ItemsSource = Array.Empty<ElfSectionInfo>();
        ElfProgramHeadersGrid.ItemsSource = Array.Empty<ElfProgramHeaderInfo>();
        ElfSecurityFindingsGrid.ItemsSource = Array.Empty<ElfSecurityFinding>();
        SourceFindingsGrid.ItemsSource = Array.Empty<SourceFinding>();
        ArchiveEntriesGrid.ItemsSource = Array.Empty<ArchiveEntryInfo>();
        ExportJsonReportButton.IsEnabled = false;
        ExportHtmlReportButton.IsEnabled = false;
        NotesList.ItemsSource = new[] { LocalizationCatalog.Get("en")["NoNotes"] };

        DecompileButton.IsEnabled = false;
        SaveDecompiledButton.IsEnabled = false;
        NativeDisassembleButton.IsEnabled = false;
        SaveNativeDisassemblyButton.IsEnabled = false;

        _languageCode = LoadLanguagePreference();
        LanguageComboBox.SelectedValue = _languageCode;
        ApplyLanguage(_languageCode);
        _isInitializing = false;

        UpdateNavigationState(0);
        AppendTerminal(T("TerminalWelcome"));
        SetStatus("StatusReady");
    }

    private string T(string key) =>
        LocalizationCatalog.Get(_languageCode).TryGetValue(key, out string? value)
            ? value
            : key;

    private void ApplyLanguage(string languageCode)
    {
        _languageCode = LocalizationCatalog.IsSupported(languageCode) ? languageCode : "en";

        foreach (var resource in LocalizationCatalog.Get(_languageCode))
            Resources[resource.Key] = resource.Value;

        ApplyGridHeaders();

        if (_currentFilePath is null)
        {
            FileNameText.Text = T("NoFileSelected");
            FilePathText.Text = T("NoFileSelected");
            if (_currentAnalysisResult is null)
                NotesList.ItemsSource = new[] { T("NoNotes") };
        }
        else
        {
            FileNameText.Text = Path.GetFileName(_currentFilePath);
            FilePathText.Text = _currentFilePath;
        }

        DecompileStatusText.Text = _decompiledArtifact is { } decompilation
            ? $"{T("StatusDecompileComplete")} · {decompilation.Code.Length:N0} characters"
            : _currentFileIsManaged ? T("DecompileReady") : T("DecompileSelectManaged");
        NativeDisassemblyStatusText.Text = _nativeDisassembly is not null
            ? $"{T("StatusDisassemblyComplete")} · {_nativeDisassembly.Length:N0} characters"
            : _currentFileIsNativeDisassemblable ? T("NativeReady") : T("NativeSelectPe");
        PeSecurityStatusText.Text = _currentAnalysisResult is null
            ? T("PeSecurityEmpty")
            : string.Format(T("PeSecurityCount"), _currentAnalysisResult.PeSecurityFindings.Count);
        ElfStatusText.Text = _currentAnalysisResult?.Elf is { } elf
            ? string.Format(T("ElfSummary"), elf.Sections.Count, elf.ProgramHeaders.Count)
            : T("ElfEmpty");
        ElfSecurityStatusText.Text = _currentAnalysisResult?.Elf is { } elfSecurity
            ? string.Format(T("ElfSecurityCount"), elfSecurity.SecurityFindings.Count)
            : T("ElfSecurityEmpty");
        SourceAnalysisStatusText.Text = _currentAnalysisResult is null
            ? T("SourceReviewEmpty")
            : string.Format(T("SourceFindingCount"), _currentAnalysisResult.SourceFindings.Count);
        ArchiveAnalysisStatusText.Text = _currentAnalysisResult is null
            ? T("ArchiveEmpty")
            : string.Format(T("ArchiveEntryCount"), _currentAnalysisResult.ArchiveEntries.Count);
        ReportStatusText.Text = _currentAnalysisResult is null
            ? T("ReportEmpty")
            : string.Format(T("ReportReady"), _currentAnalysisResult.FileName);

        Title = T("AppWindowTitle");
        SetStatus("StatusReady");
    }

    private void ApplyGridHeaders()
    {
        SetGridHeaders(SectionsGrid, "ColSection", "ColVirtualAddress", "ColVirtualSize", "ColRawSize", "ColFlags");
        SetGridHeaders(ImportsGrid, "ColLibrary", "ColFunction", "ColResolution", "ColIatRva");
        SetGridHeaders(ExportsGrid, "ColSymbol", "ColOrdinal", "ColRva", "ColForwarder");
        SetGridHeaders(ApiIndicatorsGrid, "ColSignal", "ColCategory", "ColFunction", "ColLibrary", "ColInterpretation");
        SetGridHeaders(PeSecurityFindingsGrid, "ColPeRule", "ColPeSeverity", "ColPeFinding", "ColPeEvidence", "ColPeConfidence");
        SetGridHeaders(ElfSectionsGrid, "ColElfSection", "ColElfType", "ColElfAddress", "ColElfOffset", "ColElfSize", "ColElfFlags");
        SetGridHeaders(ElfProgramHeadersGrid, "ColElfSegment", "ColElfOffset", "ColElfAddress", "ColElfFileSize", "ColElfMemorySize", "ColElfPermissions");
        SetGridHeaders(ElfSecurityFindingsGrid, "ColElfRule", "ColElfSeverity", "ColElfFinding", "ColElfEvidence", "ColElfConfidence");
        SetGridHeaders(SourceFindingsGrid, "ColRule", "ColSeverity", "ColLine", "ColFinding", "ColEvidence", "ColConfidence");
        SetGridHeaders(ArchiveEntriesGrid, "ColArchivePath", "ColUncompressed", "ColCompressed", "ColRatio", "ColUnsafePath", "ColHighRatio");
    }

    private void SetGridHeaders(DataGrid grid, params string[] keys)
    {
        for (int index = 0; index < grid.Columns.Count && index < keys.Length; index++)
            grid.Columns[index].Header = T(keys[index]);
    }

    private string LoadLanguagePreference()
    {
        try
        {
            if (!File.Exists(SettingsPath))
                return "en";

            using JsonDocument document = JsonDocument.Parse(File.ReadAllText(SettingsPath));
            if ((document.RootElement.TryGetProperty("Language", out JsonElement language) ||
                 document.RootElement.TryGetProperty("language", out language)) &&
                language.ValueKind == JsonValueKind.String)
            {
                string? value = language.GetString();
                if (!string.IsNullOrWhiteSpace(value) && LocalizationCatalog.IsSupported(value))
                    return value;
            }
        }
        catch
        {
            // Invalid or inaccessible settings are ignored; English remains the safe default.
        }

        return "en";
    }

    private void SaveLanguagePreference()
    {
        try
        {
            string? directory = Path.GetDirectoryName(SettingsPath);
            if (!string.IsNullOrWhiteSpace(directory))
                Directory.CreateDirectory(directory);

            string json = JsonSerializer.Serialize(new UserPreferences(_languageCode));
            File.WriteAllText(SettingsPath, json, new UTF8Encoding(false));
        }
        catch (Exception exception)
        {
            AppendTerminal($"[{DateTime.Now:HH:mm:ss}] Settings could not be saved: {exception.Message}");
        }
    }

    private void LanguageComboBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_isInitializing || LanguageComboBox.SelectedValue is not string languageCode ||
            !LocalizationCatalog.IsSupported(languageCode))
        {
            return;
        }

        ApplyLanguage(languageCode);
        SaveLanguagePreference();
        AppendTerminal(T("LogLanguageChanged") + languageCode);
    }

    private void UpdateFormatPanels(AnalysisResult? result)
    {
        bool isPe = result is not null &&
            (string.Equals(result.DetectedFormat, "Windows Portable Executable (PE)", StringComparison.Ordinal) ||
             result.DetectedFormat.StartsWith("Windows PE candidate", StringComparison.Ordinal));
        bool isElf = result?.Elf is not null;

        PeSectionsPanel.Visibility = isPe ? Visibility.Visible : Visibility.Collapsed;
        PeDependenciesPanel.Visibility = isPe ? Visibility.Visible : Visibility.Collapsed;
        PeSecurityPanel.Visibility = isPe ? Visibility.Visible : Visibility.Collapsed;
        PeApiIndicatorsPanel.Visibility = result?.ApiIndicators.Count > 0
            ? Visibility.Visible
            : Visibility.Collapsed;
        ElfStructurePanel.Visibility = isElf ? Visibility.Visible : Visibility.Collapsed;
        ElfSecurityPanel.Visibility = isElf ? Visibility.Visible : Visibility.Collapsed;
    }

    private void Navigate_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button button || !int.TryParse(button.Tag?.ToString(), out int index) ||
            index < 0 || index >= _navigationButtons.Length)
        {
            return;
        }

        WorkspaceTabs.SelectedIndex = index;
        UpdateNavigationState(index);
    }

    private void UpdateNavigationState(int selectedIndex)
    {
        for (int index = 0; index < _navigationButtons.Length; index++)
        {
            bool selected = index == selectedIndex;
            _navigationButtons[index].Background = selected
                ? new System.Windows.Media.SolidColorBrush(System.Windows.Media.Color.FromRgb(218, 234, 247))
                : System.Windows.Media.Brushes.Transparent;
            _navigationButtons[index].BorderBrush = selected
                ? new System.Windows.Media.SolidColorBrush(System.Windows.Media.Color.FromRgb(137, 181, 215))
                : System.Windows.Media.Brushes.Transparent;
            _navigationButtons[index].Foreground = selected
                ? new System.Windows.Media.SolidColorBrush(System.Windows.Media.Color.FromRgb(28, 79, 119))
                : new System.Windows.Media.SolidColorBrush(System.Windows.Media.Color.FromRgb(61, 91, 120));
        }
    }

    private async void OpenFile_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = T("OpenDialogTitle"),
            Filter = T("AllFilesFilter"),
            CheckFileExists = true,
            Multiselect = false
        };

        if (dialog.ShowDialog(this) == true)
            await AnalyzeFileAsync(dialog.FileName);
    }

    private async void Window_Drop(object sender, DragEventArgs e) =>
        await HandleDropAsync(e);

    private async void DropZone_Drop(object sender, DragEventArgs e) =>
        await HandleDropAsync(e);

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
        int selectionVersion = ++_fileSelectionVersion;
        SetBusy(true);
        SetStatus("StatusAnalyzing");
        AppendTerminal($"[{DateTime.Now:HH:mm:ss}] {T("StatusAnalyzing")} {path}");

        FileNameText.Text = T("StatusAnalyzing");
        FilePathText.Text = path;
        FormatText.Text = T("NotAvailable");
        SizeText.Text = "—";
        ConfidenceText.Text = "—";
        ArchitectureText.Text = T("NotAvailable");
        RuntimeText.Text = T("NotAvailable");
        SubsystemText.Text = "—";
        HashText.Text = "—";
        EntryPointText.Text = "—";
        ModifiedText.Text = "—";
        SectionsGrid.ItemsSource = Array.Empty<PeSectionInfo>();
        ImportsGrid.ItemsSource = Array.Empty<PeImportInfo>();
        ExportsGrid.ItemsSource = Array.Empty<PeExportInfo>();
        ApiIndicatorsGrid.ItemsSource = Array.Empty<PeApiIndicator>();
        PeSecurityFindingsGrid.ItemsSource = Array.Empty<PeSecurityFinding>();
        PeSecurityStatusText.Text = T("PeSecurityEmpty");
        ElfSectionsGrid.ItemsSource = Array.Empty<ElfSectionInfo>();
        ElfProgramHeadersGrid.ItemsSource = Array.Empty<ElfProgramHeaderInfo>();
        ElfSecurityFindingsGrid.ItemsSource = Array.Empty<ElfSecurityFinding>();
        ElfStatusText.Text = T("ElfEmpty");
        ElfSecurityStatusText.Text = T("ElfSecurityEmpty");
        SourceFindingsGrid.ItemsSource = Array.Empty<SourceFinding>();
        ArchiveEntriesGrid.ItemsSource = Array.Empty<ArchiveEntryInfo>();
        ExportJsonReportButton.IsEnabled = false;
        ExportHtmlReportButton.IsEnabled = false;
        SourceAnalysisStatusText.Text = T("SourceReviewEmpty");
        ArchiveAnalysisStatusText.Text = T("ArchiveEmpty");
        ReportStatusText.Text = T("ReportEmpty");
        NotesList.ItemsSource = new[] { T("StatusAnalyzing") };

        _currentFilePath = null;
        _currentFileIsManaged = false;
        _currentFileIsNativeDisassemblable = false;
        _currentAnalysisResult = null;
        UpdateFormatPanels(null);
        _currentSha256 = null;
        _decompiledArtifact = null;
        _nativeDisassembly = null;
        DecompiledCodeText.Clear();
        NativeDisassemblyText.Clear();
        DecompileStatusText.Text = T("DecompileSelectManaged");
        NativeDisassemblyStatusText.Text = T("NativeSelectPe");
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
            UpdateFormatPanels(result);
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
            ArchitectureText.Text = result.Architecture ?? T("NotAvailable");
            RuntimeText.Text = result.RuntimeOrLanguage ?? T("NotAvailable");
            SubsystemText.Text = result.Subsystem ?? "—";
            HashText.Text = result.Sha256;
            EntryPointText.Text = result.EntryPointDisplay ??
                (result.EntryPointRva is uint rva ? $"0x{rva:X8}" : "—");
            ModifiedText.Text = result.LastWriteTimeUtc.ToString("yyyy-MM-dd HH:mm:ss");
            SectionsGrid.ItemsSource = result.Sections;
            ImportsGrid.ItemsSource = result.Imports;
            ExportsGrid.ItemsSource = result.Exports;
            ApiIndicatorsGrid.ItemsSource = result.ApiIndicators;
            PeSecurityFindingsGrid.ItemsSource = result.PeSecurityFindings;
            PeSecurityStatusText.Text = string.Format(T("PeSecurityCount"), result.PeSecurityFindings.Count);
            ElfSectionsGrid.ItemsSource = result.Elf?.Sections ?? Array.Empty<ElfSectionInfo>();
            ElfProgramHeadersGrid.ItemsSource = result.Elf?.ProgramHeaders ?? Array.Empty<ElfProgramHeaderInfo>();
            ElfSecurityFindingsGrid.ItemsSource = result.Elf?.SecurityFindings ?? Array.Empty<ElfSecurityFinding>();
            ElfStatusText.Text = result.Elf is { } elf
                ? string.Format(T("ElfSummary"), elf.Sections.Count, elf.ProgramHeaders.Count)
                : T("ElfEmpty");
            ElfSecurityStatusText.Text = result.Elf is { } elfSecurity
                ? string.Format(T("ElfSecurityCount"), elfSecurity.SecurityFindings.Count)
                : T("ElfSecurityEmpty");
            SourceFindingsGrid.ItemsSource = result.SourceFindings;
            ArchiveEntriesGrid.ItemsSource = result.ArchiveEntries;
            SourceAnalysisStatusText.Text = string.Format(T("SourceFindingCount"), result.SourceFindings.Count);
            ArchiveAnalysisStatusText.Text = string.Format(T("ArchiveEntryCount"), result.ArchiveEntries.Count);
            ReportStatusText.Text = string.Format(T("ReportReady"), result.FileName);
            ExportJsonReportButton.IsEnabled = true;
            ExportHtmlReportButton.IsEnabled = true;
            NotesList.ItemsSource = result.Notes;

            DecompileButton.IsEnabled = _currentFileIsManaged;
            DecompileStatusText.Text = _currentFileIsManaged
                ? T("DecompileReady")
                : T("DecompileSelectManaged");

            NativeDisassembleButton.IsEnabled = _currentFileIsNativeDisassemblable;
            NativeDisassemblyStatusText.Text = _currentFileIsNativeDisassemblable
                ? T("NativeReady")
                : T("NativeSelectPe");

            SetStatus("StatusAnalysisComplete");
            AppendTerminal($"[{DateTime.Now:HH:mm:ss}] {result.FileName} · {FormatSize(result.SizeBytes)} · {result.DetectedFormat}");
            AppendTerminal($"[{DateTime.Now:HH:mm:ss}] SHA-256 {result.Sha256}");
        }
        catch (UnauthorizedAccessException)
        {
            if (selectionVersion != _fileSelectionVersion)
                return;

            SetStatus("StatusAccessDenied");
            MessageBox.Show(this, T("AccessDeniedMessage"), T("AccessDeniedTitle"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        catch (Exception exception)
        {
            if (selectionVersion != _fileSelectionVersion)
                return;

            SetStatus("StatusAnalysisFailed");
            AppendTerminal($"[{DateTime.Now:HH:mm:ss}] ERROR: {exception.Message}");
            MessageBox.Show(this, exception.Message, T("AnalysisErrorTitle"),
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
        if (!_currentFileIsManaged || string.IsNullOrWhiteSpace(_currentFilePath) ||
            string.IsNullOrWhiteSpace(_currentSha256))
        {
            return;
        }

        int selectionVersion = _fileSelectionVersion;
        string targetPath = _currentFilePath;
        string sourceSha256 = _currentSha256;

        // A decompilation result belongs to one immutable file-selection snapshot.
        _decompiledArtifact = null;
        DecompiledCodeText.Clear();
        SaveDecompiledButton.IsEnabled = false;

        SetBusy(true);
        DecompileButton.IsEnabled = false;
        DecompileStatusText.Text = T("StatusDecompiling");
        SetStatus("StatusDecompiling");
        AppendTerminal($"[{DateTime.Now:HH:mm:ss}] .NET decompilation started: {targetPath} [{sourceSha256}]");

        try
        {
            string source = await _dotNetDecompiler.DecompileAsync(targetPath);
            if (!IsCurrentFileSelection(selectionVersion, targetPath, sourceSha256))
                return;

            // The input may have been replaced on disk while the decompiler was running.
            string verifiedSha256 = await ComputeFileSha256Async(targetPath);
            if (!IsCurrentFileSelection(selectionVersion, targetPath, sourceSha256))
                return;

            if (!string.Equals(verifiedSha256, sourceSha256, StringComparison.OrdinalIgnoreCase))
            {
                DecompileStatusText.Text = T("DecompileSourceChanged");
                SetStatus("StatusAnalysisFailed");
                AppendTerminal($"[{DateTime.Now:HH:mm:ss}] Decompilation discarded: source file changed after analysis ({targetPath}).");
                return;
            }

            var artifact = new DecompiledArtifact(selectionVersion, targetPath, sourceSha256, source);
            _decompiledArtifact = artifact;
            DecompiledCodeText.Text = artifact.Code;
            SaveDecompiledButton.IsEnabled = true;
            DecompileStatusText.Text = $"{T("StatusDecompileComplete")} · {source.Length:N0} characters";
            SetStatus("StatusDecompileComplete");
            AppendTerminal($"[{DateTime.Now:HH:mm:ss}] C# output generated for {artifact.SourcePath} ({source.Length:N0} characters).");
        }
        catch (Exception exception)
        {
            if (!IsCurrentFileSelection(selectionVersion, targetPath, sourceSha256))
                return;

            _decompiledArtifact = null;
            DecompiledCodeText.Clear();
            SaveDecompiledButton.IsEnabled = false;
            DecompileStatusText.Text = T("DecompileErrorMessage");
            SetStatus("StatusAnalysisFailed");
            AppendTerminal($"[{DateTime.Now:HH:mm:ss}] ERROR: {exception.Message}");
            MessageBox.Show(this,
                $"{T("DecompileErrorMessage")}{Environment.NewLine}{Environment.NewLine}{exception.Message}",
                T("DecompileErrorTitle"), MessageBoxButton.OK, MessageBoxImage.Warning);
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

    private bool IsCurrentFileSelection(int selectionVersion, string path, string sha256) =>
        selectionVersion == _fileSelectionVersion &&
        string.Equals(_currentFilePath, path, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(_currentSha256, sha256, StringComparison.OrdinalIgnoreCase);

    private bool IsCurrentDecompilation(DecompiledArtifact artifact) =>
        ReferenceEquals(_decompiledArtifact, artifact) &&
        IsCurrentFileSelection(artifact.SelectionVersion, artifact.SourcePath, artifact.SourceSha256);

    private static async Task<string> ComputeFileSha256Async(string path)
    {
        await using var stream = new FileStream(
            path, FileMode.Open, FileAccess.Read, FileShare.Read,
            bufferSize: 128 * 1024,
            options: FileOptions.Asynchronous | FileOptions.SequentialScan);

        byte[] hash = await SHA256.HashDataAsync(stream);
        return Convert.ToHexString(hash);
    }

    private async void SaveDecompiledButton_Click(object sender, RoutedEventArgs e)
    {
        if (_decompiledArtifact is not { } artifact || !IsCurrentDecompilation(artifact))
        {
            SaveDecompiledButton.IsEnabled = false;
            if (_decompiledArtifact is not null)
            {
                _decompiledArtifact = null;
                DecompiledCodeText.Clear();
                DecompileStatusText.Text = T("DecompileSourceChanged");
            }
            return;
        }

        string suggestedName = $"{Path.GetFileNameWithoutExtension(artifact.SourcePath)}.decompiled.cs";
        var dialog = new SaveFileDialog
        {
            Title = T("SaveCsDialogTitle"),
            FileName = suggestedName,
            Filter = T("CsFilter"),
            AddExtension = true,
            DefaultExt = ".cs"
        };

        if (dialog.ShowDialog(this) != true)
            return;

        // Re-check both selection and on-disk contents before writing the snapshot.
        if (!IsCurrentDecompilation(artifact))
        {
            SaveDecompiledButton.IsEnabled = false;
            DecompileStatusText.Text = T("DecompileSourceChanged");
            AppendTerminal($"[{DateTime.Now:HH:mm:ss}] C# export cancelled: the selected source changed.");
            return;
        }

        try
        {
            string verifiedSha256 = await ComputeFileSha256Async(artifact.SourcePath);
            if (!IsCurrentDecompilation(artifact))
                return;

            if (!string.Equals(verifiedSha256, artifact.SourceSha256, StringComparison.OrdinalIgnoreCase))
            {
                _decompiledArtifact = null;
                DecompiledCodeText.Clear();
                SaveDecompiledButton.IsEnabled = false;
                DecompileStatusText.Text = T("DecompileSourceChanged");
                SetStatus("StatusAnalysisFailed");
                AppendTerminal($"[{DateTime.Now:HH:mm:ss}] C# export cancelled: source file changed after decompilation ({artifact.SourcePath}).");
                return;
            }

            await File.WriteAllTextAsync(dialog.FileName, artifact.Code, new UTF8Encoding(false));
            AppendTerminal($"[{DateTime.Now:HH:mm:ss}] Saved C# output for {artifact.SourcePath} (SHA-256 {artifact.SourceSha256}): {dialog.FileName}");

            if (IsCurrentDecompilation(artifact))
            {
                DecompileStatusText.Text = $"{T("StatusSaved")} {dialog.FileName}";
                SetStatus("StatusSaved");
            }
        }
        catch (Exception exception)
        {
            AppendTerminal($"[{DateTime.Now:HH:mm:ss}] EXPORT ERROR: {exception.Message}");
            MessageBox.Show(this, exception.Message, T("ErrorTitle"),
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
        NativeDisassemblyStatusText.Text = T("StatusDisassembling");
        SetStatus("StatusDisassembling");
        AppendTerminal($"[{DateTime.Now:HH:mm:ss}] Native disassembly started: {targetPath}");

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
            NativeDisassemblyStatusText.Text = $"{T("StatusDisassemblyComplete")} · {listing.Length:N0} characters";
            SetStatus("StatusDisassemblyComplete");
            AppendTerminal($"[{DateTime.Now:HH:mm:ss}] ASM listing generated ({listing.Length:N0} characters).");
        }
        catch (Exception exception)
        {
            if (selectionVersion != _fileSelectionVersion)
                return;

            _nativeDisassembly = null;
            NativeDisassemblyText.Clear();
            NativeDisassemblyStatusText.Text = T("NativeErrorMessage");
            SetStatus("StatusAnalysisFailed");
            AppendTerminal($"[{DateTime.Now:HH:mm:ss}] ERROR: {exception.Message}");
            MessageBox.Show(this,
                $"{T("NativeErrorMessage")}{Environment.NewLine}{Environment.NewLine}{exception.Message}",
                T("NativeErrorTitle"), MessageBoxButton.OK, MessageBoxImage.Warning);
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

        string assemblyListing = _nativeDisassembly;
        string? sourceFilePath = _currentFilePath;
        string suggestedName = string.IsNullOrWhiteSpace(sourceFilePath)
            ? "disassembly.asm"
            : $"{Path.GetFileNameWithoutExtension(sourceFilePath)}.asm";

        var dialog = new SaveFileDialog
        {
            Title = T("SaveAsmDialogTitle"),
            FileName = suggestedName,
            Filter = T("AsmFilter"),
            AddExtension = true,
            DefaultExt = ".asm"
        };

        if (dialog.ShowDialog(this) != true)
            return;

        try
        {
            await File.WriteAllTextAsync(dialog.FileName, assemblyListing, new UTF8Encoding(false));
            NativeDisassemblyStatusText.Text = $"{T("StatusSaved")} {dialog.FileName}";
            SetStatus("StatusSaved");
            AppendTerminal($"[{DateTime.Now:HH:mm:ss}] Saved ASM listing: {dialog.FileName}");
        }
        catch (Exception exception)
        {
            MessageBox.Show(this, exception.Message, T("ErrorTitle"),
                MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private async void ExportReport_Click(object sender, RoutedEventArgs e)
    {
        if (_currentAnalysisResult is null || sender is not Button button)
        {
            SetStatus("StatusFileRequired");
            return;
        }

        bool html = string.Equals(button.Tag?.ToString(), "html", StringComparison.OrdinalIgnoreCase);
        string extension = html ? ".html" : ".json";
        string fileName = Path.GetFileNameWithoutExtension(_currentAnalysisResult.FileName) + ".umveil-report" + extension;
        var dialog = new SaveFileDialog
        {
            Title = html ? T("SaveHtmlReportTitle") : T("SaveJsonReportTitle"),
            FileName = fileName,
            Filter = html ? "HTML report (*.html)|*.html" : "JSON report (*.json)|*.json",
            AddExtension = true,
            DefaultExt = extension
        };

        if (dialog.ShowDialog(this) != true)
            return;

        try
        {
            string content = html
                ? _reportExporter.CreateHtml(_currentAnalysisResult)
                : _reportExporter.CreateJson(_currentAnalysisResult);
            await File.WriteAllTextAsync(dialog.FileName, content, new UTF8Encoding(false));
            ReportStatusText.Text = T("ReportSaved") + " " + dialog.FileName;
            SetStatus("StatusSaved");
            AppendTerminal($"[{DateTime.Now:HH:mm:ss}] Exported {(html ? "HTML" : "JSON")} report: {dialog.FileName}");
        }
        catch (Exception exception)
        {
            AppendTerminal($"[{DateTime.Now:HH:mm:ss}] REPORT ERROR: {exception.Message}");
            MessageBox.Show(this, exception.Message, T("ErrorTitle"),
                MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void CopyHash_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(_currentSha256))
        {
            SetStatus("StatusFileRequired");
            return;
        }

        try
        {
            Clipboard.SetText(_currentSha256);
            SetStatus("StatusHashCopied");
            AppendTerminal($"[{DateTime.Now:HH:mm:ss}] {T("StatusHashCopied")}");
        }
        catch (Exception exception)
        {
            StatusText.Text = exception.Message;
        }
    }

    private void RunTerminalCommand_Click(object sender, RoutedEventArgs e)
    {
        string command = TerminalInput.Text.Trim();
        if (command.Length == 0)
            return;

        AppendTerminal($"> {command}");
        TerminalInput.Clear();

        if (string.Equals(command, "clear", StringComparison.OrdinalIgnoreCase))
        {
            TerminalOutput.Clear();
            AppendTerminal(T("TerminalCleared"));
            return;
        }

        if (string.Equals(command, "help", StringComparison.OrdinalIgnoreCase))
        {
            AppendTerminal(T("TerminalHelp"));
            return;
        }

        if (string.Equals(command, "status", StringComparison.OrdinalIgnoreCase))
        {
            AppendTerminal(T("TerminalStatus") + ": " + StatusText.Text);
            return;
        }

        if (string.Equals(command, "reports", StringComparison.OrdinalIgnoreCase))
        {
            WorkspaceTabs.SelectedIndex = 7;
            UpdateNavigationState(7);
            AppendTerminal(T("Reports"));
            return;
        }

        if (string.Equals(command, "source", StringComparison.OrdinalIgnoreCase))
        {
            WorkspaceTabs.SelectedIndex = 5;
            UpdateNavigationState(5);
            AppendTerminal(T("SourceReview"));
            return;
        }

        if (string.Equals(command, "archive", StringComparison.OrdinalIgnoreCase))
        {
            WorkspaceTabs.SelectedIndex = 6;
            UpdateNavigationState(6);
            AppendTerminal(T("ArchiveContents"));
            return;
        }

        if (string.Equals(command, "file", StringComparison.OrdinalIgnoreCase))
        {
            AppendTerminal(string.IsNullOrWhiteSpace(_currentFilePath)
                ? T("TerminalNoFile")
                : T("TerminalFile") + _currentFilePath);
            return;
        }

        if (string.Equals(command, "hash", StringComparison.OrdinalIgnoreCase))
        {
            AppendTerminal(_currentSha256 is null
                ? T("TerminalNoFile")
                : T("TerminalHash") + _currentSha256);
            return;
        }

        if (command.StartsWith("open ", StringComparison.OrdinalIgnoreCase))
        {
            string path = command[5..].Trim().Trim('"');
            if (File.Exists(path))
            {
                _ = AnalyzeFileAsync(path);
            }
            else
            {
                AppendTerminal($"File not found: {path}");
            }
            return;
        }

        AppendTerminal(T("TerminalUnknownCommand"));
    }

    private void TerminalInput_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter)
            return;

        e.Handled = true;
        RunTerminalCommand_Click(sender, e);
    }

    private void AppendTerminal(string message)
    {
        string line = message.StartsWith("[", StringComparison.Ordinal)
            ? message
            : $"[{DateTime.Now:HH:mm:ss}] {message}";

        TerminalOutput.AppendText(line + Environment.NewLine);
        TerminalOutput.ScrollToEnd();
    }

    private void SetStatus(string key) => StatusText.Text = T(key);

    private void SetBusy(bool isBusy)
    {
        Mouse.OverrideCursor = isBusy ? Cursors.Wait : null;
        BusyIndicator.Visibility = isBusy ? Visibility.Visible : Visibility.Collapsed;
        BusyIndicator.IsIndeterminate = isBusy;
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

    private sealed record DecompiledArtifact(int SelectionVersion, string SourcePath, string SourceSha256, string Code);
    private sealed record UserPreferences(string Language);
}
