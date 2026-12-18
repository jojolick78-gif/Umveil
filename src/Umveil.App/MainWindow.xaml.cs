using Microsoft.Win32;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Umveil.Core.Models;
using Umveil.Core.Services;

namespace Umveil.App;

public partial class MainWindow : Window
{
    private readonly FileAnalyzer _analyzer = new();
    private readonly DotNetDecompiler _dotNetDecompiler = new();
    private readonly NativeDisassembler _nativeDisassembler = new();
    private readonly PortableNativeDisassembler _portableNativeDisassembler = new();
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
    private CancellationTokenSource? _analysisCancellation;
    private CancellationTokenSource? _projectSourceAnalysisCancellation;
    private int _projectSourceSelectionVersion;
    private CancellationTokenSource? _decompilationCancellation;
    private CancellationTokenSource? _nativeDisassemblyCancellation;
    private bool _isClosing;
    private string _themeCode = "aero";
    private string _accentCode = "blue";
    private double _uiScale = 1.0;
    private double _sidebarWidth = 224;

    private const long MaximumSettingsFileBytes = 1024 * 1024;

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
        ElfDependenciesGrid.ItemsSource = Array.Empty<string>();
        ElfDynamicSymbolsGrid.ItemsSource = Array.Empty<ElfDynamicSymbolInfo>();
        ElfRelocationsGrid.ItemsSource = Array.Empty<ElfRelocationInfo>();
        MachOSlicesGrid.ItemsSource = Array.Empty<MachOSliceInfo>();
        MachOLoadCommandsGrid.ItemsSource = Array.Empty<MachOLoadCommandInfo>();
        MachOSegmentsGrid.ItemsSource = Array.Empty<MachOSegmentInfo>();
        MachOSectionsGrid.ItemsSource = Array.Empty<MachOSectionInfo>();
        MachOSymbolsGrid.ItemsSource = Array.Empty<MachOSymbolInfo>();
        JavaInterfacesGrid.ItemsSource = Array.Empty<string>();
        JavaFieldsGrid.ItemsSource = Array.Empty<JavaMemberInfo>();
        JavaMethodsGrid.ItemsSource = Array.Empty<JavaMemberInfo>();
        JavaConstantPoolGrid.ItemsSource = Array.Empty<JavaConstantPoolInfo>();
        JavaAttributesGrid.ItemsSource = Array.Empty<JavaAttributeInfo>();
        JavaPseudocodeGrid.ItemsSource = Array.Empty<JavaMemberInfo>();
        JavaInstructionsGrid.ItemsSource = Array.Empty<JavaInstructionInfo>();
        JavaBasicBlocksGrid.ItemsSource = Array.Empty<JavaBasicBlockInfo>();
        JavaCallSitesGrid.ItemsSource = Array.Empty<JavaCallSiteInfo>();
        JavaExceptionHandlersGrid.ItemsSource = Array.Empty<JavaExceptionHandlerInfo>();
        JavaResolvedCallGraphGrid.ItemsSource = Array.Empty<JavaResolvedCallInfo>();
        PythonCodeObjectsGrid.ItemsSource = Array.Empty<PythonCodeObjectInfo>();
        PythonPseudocodeGrid.ItemsSource = Array.Empty<PythonCodeObjectInfo>();
        PythonInstructionsGrid.ItemsSource = Array.Empty<PythonInstructionInfo>();
        PythonBasicBlocksGrid.ItemsSource = Array.Empty<PythonBasicBlockInfo>();
        PythonExceptionHandlersGrid.ItemsSource = Array.Empty<PythonExceptionHandlerInfo>();
        PythonCallSitesGrid.ItemsSource = Array.Empty<PythonCallSiteInfo>();
        ElfSecurityFindingsGrid.ItemsSource = Array.Empty<ElfSecurityFinding>();
        BinaryStringsGrid.ItemsSource = Array.Empty<BinaryStringInfo>();
        SourceFindingsGrid.ItemsSource = Array.Empty<SourceFinding>();
        ArchiveEntriesGrid.ItemsSource = Array.Empty<ArchiveEntryInfo>();
        ArchiveJavaClassesGrid.ItemsSource = Array.Empty<ArchiveClassInfo>();
        ExportJsonReportButton.IsEnabled = false;
        ExportHtmlReportButton.IsEnabled = false;
        NotesList.ItemsSource = new[] { LocalizationCatalog.Get("en")["NoNotes"] };

        DecompileButton.IsEnabled = false;
        SaveDecompiledButton.IsEnabled = false;
        NativeDisassembleButton.IsEnabled = false;
        SaveNativeDisassemblyButton.IsEnabled = false;

        UserPreferences preferences = LoadPreferences();
        _languageCode = preferences.Language;
        _themeCode = preferences.Theme;
        _accentCode = preferences.Accent;
        _uiScale = preferences.UiScale;
        _sidebarWidth = preferences.SidebarWidth;

        LanguageComboBox.SelectedValue = _languageCode;
        ThemeComboBox.SelectedValue = _themeCode;
        AccentComboBox.SelectedValue = _accentCode;
        UiScaleComboBox.SelectedValue = _uiScale.ToString("0.0", CultureInfo.InvariantCulture);
        SidebarWidthComboBox.SelectedValue = _sidebarWidth.ToString("0", CultureInfo.InvariantCulture);
        ApplyLanguage(_languageCode);
        ApplyAppearance();
        _isInitializing = false;

        UpdateNavigationState(0);
        AppendTerminal(T("TerminalWelcome"));
        SetStatus("StatusReady");
        Closed += (_, _) =>
        {
            _isClosing = true;
            _analysisCancellation?.Cancel();
            _projectSourceAnalysisCancellation?.Cancel();
            _decompilationCancellation?.Cancel();
            _nativeDisassemblyCancellation?.Cancel();
        };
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
        BinaryStringsStatusText.Text = _currentAnalysisResult?.BinaryStrings is { } binaryStrings
            ? string.Format(T("BinaryStringsSummary"), binaryStrings.Strings.Count, binaryStrings.Engine,
                binaryStrings.ScannedBytes, binaryStrings.Truncated ? T("BinaryStringsTruncated") : string.Empty)
            : T("BinaryStringsEmpty");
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
        SetGridHeaders(MachOSlicesGrid, "ColMachOArchitecture", "ColMachOCpuType", "ColMachOCpuSubtype", "ColMachOClass", "ColMachOEndianness", "ColMachOFileType", "ColMachOOffset", "ColMachOSize", "ColMachOCommands", "ColMachOSegmentCount", "ColMachOSectionCount", "ColMachOEntryPoint");
        SetGridHeaders(MachOLoadCommandsGrid, "ColMachOCommand", "ColMachOCommandSize", "ColMachOSummary");
        SetGridHeaders(MachOSegmentsGrid, "ColMachOSegment", "ColMachOVmAddress", "ColMachOVmSize", "ColMachOFileOffset", "ColMachOFileSize", "ColMachOMaxProtection", "ColMachOProtection", "ColMachOSectionCount");
        SetGridHeaders(MachOSectionsGrid, "ColMachOSection", "ColMachOSegment", "ColMachOAddress", "ColMachOSize", "ColMachOFileOffset", "ColMachOFlags");
        SetGridHeaders(MachOSymbolsGrid, "ColMachOSymbolName", "ColMachOSymbolType", "ColMachOSymbolBinding", "ColMachOSymbolSection", "ColMachOSymbolDescription", "ColMachOSymbolValue");
        SetGridHeaders(JavaInterfacesGrid, "ColJavaInterface");
        SetGridHeaders(JavaFieldsGrid, "ColJavaName", "ColJavaDescriptor", "ColJavaAccess", "ColJavaAttributes");
        SetGridHeaders(JavaMethodsGrid, "ColJavaName", "ColJavaDescriptor", "ColJavaCodeBytes", "ColJavaInstructions", "ColJavaAccess");
        SetGridHeaders(JavaConstantPoolGrid, "ColJavaIndex", "ColJavaTag", "ColJavaValue");
        SetGridHeaders(JavaAttributesGrid, "ColJavaScope", "ColJavaAttribute", "ColJavaLength");
        SetGridHeaders(JavaPseudocodeGrid, "ColJavaFlowMethod", "ColJavaPseudoCode");
        SetGridHeaders(JavaInstructionsGrid, "ColJavaFlowMethod", "ColJavaFlowOffset", "ColJavaFlowOpcode", "ColJavaFlowOperand", "ColJavaFlowTargets");
        SetGridHeaders(JavaBasicBlocksGrid, "ColJavaFlowMethod", "ColJavaFlowBlock", "ColJavaFlowStart", "ColJavaFlowEnd", "ColJavaFlowTerminator", "ColJavaFlowReachable", "ColJavaFlowSuccessors");
        SetGridHeaders(JavaCallSitesGrid, "ColJavaFlowMethod", "ColJavaFlowOffset", "ColJavaFlowOpcode", "ColJavaFlowTarget", "ColJavaFlowEvidence");
        SetGridHeaders(PythonCodeObjectsGrid, "ColPyCodeName", "ColPyCodeFile", "ColPyCodeLine", "ColPyCodeArgs", "ColPyCodeBytes", "ColPyCodeInstructions");
        SetGridHeaders(PythonPseudocodeGrid, "ColPyCodeName", "ColPyPseudoCode");
        SetGridHeaders(PythonInstructionsGrid, "ColPyInstructionCode", "ColPyInstructionOffset", "ColPyInstructionOpcode", "ColPyInstructionArgument", "ColPyInstructionOperand");
        SetGridHeaders(PythonBasicBlocksGrid, "ColPyBlockCode", "ColPyBlockIndex", "ColPyBlockStart", "ColPyBlockEnd", "ColPyBlockTerminator", "ColPyBlockReachable", "ColPyBlockSuccessors");
        SetGridHeaders(PythonCallSitesGrid, "ColPyCallCode", "ColPyCallOffset", "ColPyCallOpcode", "ColPyCallTarget", "ColPyCallEvidence");
        SetGridHeaders(SourceFindingsGrid, "ColRule", "ColSourceFile", "ColSeverity", "ColLine", "ColFinding", "ColEvidence", "ColConfidence");
        SetGridHeaders(ArchiveEntriesGrid, "ColArchivePath", "ColUncompressed", "ColCompressed", "ColRatio", "ColUnsafePath", "ColHighRatio");
        SetGridHeaders(ArchiveJavaClassesGrid, "ColArchiveJavaPath", "ColArchiveJavaClass", "ColArchiveJavaSuper", "ColArchiveJavaVersion", "ColArchiveJavaFields", "ColArchiveJavaMethods", "ColArchiveJavaSource");
        SetGridHeaders(ArchiveJavaCallGraphGrid, "ColArchiveJavaCallCallerEntry", "ColArchiveJavaCallCaller", "ColArchiveJavaCallTargetEntry", "ColArchiveJavaCallTarget", "ColArchiveJavaCallOffset", "ColArchiveJavaCallOpcode", "ColArchiveJavaCallResolution");
        ArchiveJavaClassesStatusText.Text = _currentAnalysisResult?.ArchiveClasses is { Count: > 0 } archiveClasses
            ? string.Format(T("ArchiveJavaClassCount"), archiveClasses.Count)
            : T("ArchiveJavaClassesEmpty");
        IReadOnlyList<ArchiveJavaCallEdge> archiveJavaCallGraph =
            _currentAnalysisResult?.ArchiveJavaCallGraph ?? Array.Empty<ArchiveJavaCallEdge>();
        ArchiveJavaCallGraphGrid.ItemsSource = archiveJavaCallGraph;
        ArchiveJavaCallGraphStatusText.Text = archiveJavaCallGraph.Count > 0
            ? string.Format(T("ArchiveJavaCallGraphCount"), archiveJavaCallGraph.Count)
            : T("ArchiveJavaCallGraphEmpty");
    }

    private void SetGridHeaders(DataGrid grid, params string[] keys)
    {
        for (int index = 0; index < grid.Columns.Count && index < keys.Length; index++)
            grid.Columns[index].Header = T(keys[index]);
    }

    private UserPreferences LoadPreferences()
    {
        try
        {
            if (!File.Exists(SettingsPath))
                return new UserPreferences();

            using var settingsStream = new FileStream(
                SettingsPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            long settingsLength = settingsStream.Length;
            if (settingsLength == 0 || settingsLength > MaximumSettingsFileBytes)
                return new UserPreferences();

            byte[] settingsBytes = GC.AllocateUninitializedArray<byte>((int)settingsLength);
            settingsStream.ReadExactly(settingsBytes);
            if (settingsStream.Length != settingsLength)
                return new UserPreferences();

            using JsonDocument document = JsonDocument.Parse(
                settingsBytes, new JsonDocumentOptions { MaxDepth = 16 });
            JsonElement root = document.RootElement;

            string ReadString(string name, string fallback)
            {
                if (TryGetSetting(root, name, out JsonElement value) &&
                    value.ValueKind == JsonValueKind.String)
                {
                    return value.GetString() ?? fallback;
                }
                return fallback;
            }

            double ReadNumber(string name, double fallback)
            {
                if (TryGetSetting(root, name, out JsonElement value))
                {
                    if (value.ValueKind == JsonValueKind.Number && value.TryGetDouble(out double number))
                        return number;
                    if (value.ValueKind == JsonValueKind.String &&
                        double.TryParse(value.GetString(), NumberStyles.Float, CultureInfo.InvariantCulture, out number))
                        return number;
                }
                return fallback;
            }

            string language = ReadString("Language", "en");
            string theme = ReadString("Theme", "aero").ToLowerInvariant();
            string accent = ReadString("Accent", "blue").ToLowerInvariant();
            double scale = ReadNumber("UiScale", 1.0);
            double sidebar = ReadNumber("SidebarWidth", 224);

            return new UserPreferences(
                LocalizationCatalog.IsSupported(language) ? language : "en",
                theme is "aero" or "dark" or "classic" ? theme : "aero",
                accent is "blue" or "teal" or "purple" or "orange" ? accent : "blue",
                scale is >= 0.9 and <= 1.2 ? scale : 1.0,
                sidebar is 200 or 224 or 260 ? sidebar : 224);
        }
        catch
        {
            // A corrupt or inaccessible settings file must not prevent the application from starting.
            return new UserPreferences();
        }
    }

    private static bool TryGetSetting(JsonElement root, string name, out JsonElement value)
    {
        value = default;
        if (root.ValueKind != JsonValueKind.Object)
            return false;

        if (root.TryGetProperty(name, out value))
            return true;

        string camelCaseName = char.ToLowerInvariant(name[0]).ToString() + name[1..];
        return root.TryGetProperty(camelCaseName, out value);
    }

    private void SavePreferences()
    {
        string? temporaryPath = null;
        try
        {
            string? directory = Path.GetDirectoryName(SettingsPath);
            if (!string.IsNullOrWhiteSpace(directory))
                Directory.CreateDirectory(directory);

            temporaryPath = SettingsPath + ".tmp";
            string json = JsonSerializer.Serialize(new UserPreferences(
                _languageCode, _themeCode, _accentCode, _uiScale, _sidebarWidth));
            File.WriteAllText(temporaryPath, json, new UTF8Encoding(false));
            File.Move(temporaryPath, SettingsPath, overwrite: true);
            AppearanceStatusText.Text = T("AppearanceSaved");
        }
        catch (Exception exception)
        {
            AppearanceStatusText.Text = T("AppearanceSaveFailed");
            AppendTerminal($"[{DateTime.Now:HH:mm:ss}] Settings could not be saved: {exception.Message}");
            try
            {
                if (temporaryPath is not null && File.Exists(temporaryPath))
                    File.Delete(temporaryPath);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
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
        SavePreferences();
        AppendTerminal(T("LogLanguageChanged") + languageCode);
    }

    private void AppearanceComboBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_isInitializing)
            return;

        _themeCode = ThemeComboBox.SelectedValue as string ?? "aero";
        _accentCode = AccentComboBox.SelectedValue as string ?? "blue";

        if (UiScaleComboBox.SelectedValue is string scaleText &&
            double.TryParse(scaleText, NumberStyles.Float, CultureInfo.InvariantCulture, out double scale))
            _uiScale = scale;

        if (SidebarWidthComboBox.SelectedValue is string widthText &&
            double.TryParse(widthText, NumberStyles.Float, CultureInfo.InvariantCulture, out double width))
            _sidebarWidth = width;

        ApplyAppearance();
        SavePreferences();
        AppendTerminal(T("AppearanceApplied"));
    }

    private void ResetAppearanceButton_Click(object sender, RoutedEventArgs e)
    {
        _isInitializing = true;
        _themeCode = "aero";
        _accentCode = "blue";
        _uiScale = 1.0;
        _sidebarWidth = 224;
        ThemeComboBox.SelectedValue = _themeCode;
        AccentComboBox.SelectedValue = _accentCode;
        UiScaleComboBox.SelectedValue = "1.0";
        SidebarWidthComboBox.SelectedValue = "224";
        _isInitializing = false;

        ApplyAppearance();
        SavePreferences();
        AppendTerminal(T("AppearanceResetDone"));
    }

    private void ApplyAppearance()
    {
        AppearancePalette palette = _themeCode switch
        {
            "dark" => new(
                "#172331", "#213247", "#3B526A", "#E4EDF7", "#A6B8CA", "#B8C9D9",
                "#283D53", "#304A63", "#335C7C", "#FFFFFF"),
            "classic" => new(
                "#F0F0F0", "#FFFFFF", "#A0A0A0", "#202020", "#686868", "#505050",
                "#E6E6E6", "#DCEBFA", "#C6DCF0", "#173D63"),
            _ => new(
                "#EDF3FA", "#FFFFFF", "#8EAAC6", "#233B54", "#5B7188", "#526A83",
                "#E6EEF7", "#E4EFF8", "#D2E3F2", "#1D4B73")
        };

        string accentHex = _accentCode switch
        {
            "teal" => "#168A83",
            "purple" => "#7356AE",
            "orange" => "#C66A2B",
            _ => "#2E79B8"
        };
        Color accent = ParseColor(accentHex);
        Color accentLight = Blend(accent, Colors.White, 0.38);
        Color accentDark = Blend(accent, Colors.Black, 0.22);

        SetBrush("CanvasBrush", palette.Canvas);
        SetBrush("SurfaceBrush", palette.Surface);
        SetBrush("LineBrush", palette.Line);
        SetBrush("MutedBrush", palette.Muted);
        SetBrush("SecondaryBrush", palette.Secondary);
        SetBrush("TextBrush", palette.Text);
        SetBrush("SoftBrush", palette.Soft);
        SetBrush("HoverBrush", palette.Hover);
        SetBrush("SelectedBrush", palette.Selected);
        SetBrush("SelectedTextBrush", palette.SelectedText);
        SetBrush("AccentBrush", accent);
        SetBrush("AccentDarkBrush", accentDark);

        Resources["AeroHeaderBrush"] = Gradient(palette.Surface, palette.Canvas);
        Resources["AeroSidebarBrush"] = Gradient(palette.Surface, palette.Soft, horizontal: true);
        Resources["AeroFooterBrush"] = Gradient(palette.Canvas, palette.Surface);
        Resources["AeroBrandBrush"] = Gradient(accentLight, accentDark);
        Resources["AeroButtonBrush"] = Gradient(palette.Surface, palette.Soft);
        Resources["AeroPrimaryButtonBrush"] = Gradient(accentLight, accent);

        Background = new SolidColorBrush(ParseColor(palette.Canvas));
        Foreground = new SolidColorBrush(ParseColor(palette.Text));
        WorkspaceLayout.LayoutTransform = new ScaleTransform(_uiScale, _uiScale);
        WorkspaceLayout.ColumnDefinitions[0].Width = new GridLength(_sidebarWidth);
        UpdateNavigationState(WorkspaceTabs.SelectedIndex);
    }

    private void SetBrush(string key, string color) =>
        Resources[key] = new SolidColorBrush(ParseColor(color));

    private void SetBrush(string key, Color color) =>
        Resources[key] = new SolidColorBrush(color);

    private static LinearGradientBrush Gradient(string top, string bottom, bool horizontal = false) =>
        new(ParseColor(top), ParseColor(bottom),
            new Point(0, 0),
            horizontal ? new Point(1, 0) : new Point(0, 1));

    private static LinearGradientBrush Gradient(Color top, Color bottom, bool horizontal = false) =>
        new(top, bottom,
            new Point(0, 0),
            horizontal ? new Point(1, 0) : new Point(0, 1));

    private static Color ParseColor(string hex) =>
        (Color)ColorConverter.ConvertFromString(hex)!;

    private static Color Blend(Color first, Color second, double amount) =>
        Color.FromArgb(
            (byte)(first.A + (second.A - first.A) * amount),
            (byte)(first.R + (second.R - first.R) * amount),
            (byte)(first.G + (second.G - first.G) * amount),
            (byte)(first.B + (second.B - first.B) * amount));

    private void UpdateFormatPanels(AnalysisResult? result)
    {
        bool isPe = result is not null &&
            (string.Equals(result.DetectedFormat, "Windows Portable Executable (PE)", StringComparison.Ordinal) ||
             result.DetectedFormat.StartsWith("Windows PE candidate", StringComparison.Ordinal));
        bool isElf = result?.Elf is not null;
        bool isMachO = result?.MachO is not null;
        bool isJavaClass = result?.JavaClass is not null;
        bool isPythonBytecode = result?.PythonBytecode is not null;

        PeSectionsPanel.Visibility = isPe ? Visibility.Visible : Visibility.Collapsed;
        PeDependenciesPanel.Visibility = isPe ? Visibility.Visible : Visibility.Collapsed;
        PeSecurityPanel.Visibility = isPe ? Visibility.Visible : Visibility.Collapsed;
        PeApiIndicatorsPanel.Visibility = result?.ApiIndicators.Count > 0
            ? Visibility.Visible
            : Visibility.Collapsed;
        ElfStructurePanel.Visibility = isElf ? Visibility.Visible : Visibility.Collapsed;
        ElfSecurityPanel.Visibility = isElf ? Visibility.Visible : Visibility.Collapsed;
        MachOStructurePanel.Visibility = isMachO ? Visibility.Visible : Visibility.Collapsed;
        JavaClassPanel.Visibility = isJavaClass ? Visibility.Visible : Visibility.Collapsed;
        PythonBytecodePanel.Visibility = isPythonBytecode ? Visibility.Visible : Visibility.Collapsed;
        BinaryStringsPanel.Visibility = result?.BinaryStrings is not null
            ? Visibility.Visible
            : Visibility.Collapsed;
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
                ? (Brush)Resources["SelectedBrush"]
                : Brushes.Transparent;
            _navigationButtons[index].BorderBrush = selected
                ? (Brush)Resources["AccentBrush"]
                : Brushes.Transparent;
            _navigationButtons[index].Foreground = selected
                ? (Brush)Resources["SelectedTextBrush"]
                : (Brush)Resources["SecondaryBrush"];
        }
    }

    private async void AnalyzeCSharpProject_Click(object sender, RoutedEventArgs e)
    {
        if (_analysisCancellation is not null)
        {
            MessageBox.Show(this, T("SourceProjectBusy"), T("SourceProjectDialogTitle"),
                MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        var dialog = new OpenFileDialog
        {
            Title = T("SourceProjectDialogTitle"),
            Filter = T("CSharpFilesFilter"),
            CheckFileExists = true,
            Multiselect = true
        };
        if (dialog.ShowDialog(this) != true)
            return;

        int selectionVersion = ++_projectSourceSelectionVersion;
        _projectSourceAnalysisCancellation?.Cancel();
        var cancellation = new CancellationTokenSource();
        _projectSourceAnalysisCancellation = cancellation;

        AnalyzeCSharpProjectButton.IsEnabled = false;
        SourceAnalysisStatusText.Text = T("SourceProjectAnalyzing");
        CancelAnalysisButton.Visibility = Visibility.Visible;
        CancelAnalysisButton.IsEnabled = true;
        SetBusy(true);
        SetStatus("StatusAnalyzing");
        AppendTerminal($"[{DateTime.Now:HH:mm:ss}] {T("SourceProjectAnalyzing")} ({dialog.FileNames.Length} files)");

        try
        {
            CSharpProjectSourceAnalysisResult result = await Task.Run(
                () => CSharpProjectSourceAnalyzer.AnalyzeFilesAsync(dialog.FileNames, cancellation.Token),
                cancellation.Token);
            if (selectionVersion != _projectSourceSelectionVersion)
                return;

            SourceFindingsGrid.ItemsSource = result.Findings;
            string summary = string.Format(
                CultureInfo.CurrentCulture,
                T("SourceProjectResultSummary"),
                result.AnalyzedFiles.Count,
                result.CallEdges.Count,
                result.Findings.Count);
            SourceAnalysisStatusText.Text = result.LimitReached
                ? $"{summary} {T("SourceProjectPartial")}"
                : summary;
            AppendTerminal($"[{DateTime.Now:HH:mm:ss}] {summary}");
            foreach (string note in result.Notes.Where(note => note.StartsWith("Skipped", StringComparison.Ordinal)).Take(12))
                AppendTerminal($"[{DateTime.Now:HH:mm:ss}] {note}");
            SetStatus("StatusAnalysisComplete");
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
        {
            if (selectionVersion == _projectSourceSelectionVersion)
            {
                SourceAnalysisStatusText.Text = T("StatusAnalysisCancelled");
                SetStatus("StatusAnalysisCancelled");
            }
        }
        catch (Exception exception)
        {
            if (selectionVersion != _projectSourceSelectionVersion)
                return;

            SourceAnalysisStatusText.Text = T("StatusAnalysisFailed");
            AppendTerminal($"[{DateTime.Now:HH:mm:ss}] ERROR: {exception.Message}");
            MessageBox.Show(this, exception.Message, T("AnalysisErrorTitle"),
                MessageBoxButton.OK, MessageBoxImage.Error);
            SetStatus("StatusAnalysisFailed");
        }
        finally
        {
            if (selectionVersion == _projectSourceSelectionVersion)
            {
                if (ReferenceEquals(_projectSourceAnalysisCancellation, cancellation))
                    _projectSourceAnalysisCancellation = null;
                AnalyzeCSharpProjectButton.IsEnabled = true;
                CancelAnalysisButton.Visibility = Visibility.Collapsed;
                CancelAnalysisButton.IsEnabled = true;
                SetBusy(false);
            }
            cancellation.Dispose();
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
        _projectSourceSelectionVersion++;
        _projectSourceAnalysisCancellation?.Cancel();
        _projectSourceAnalysisCancellation = null;
        AnalyzeCSharpProjectButton.IsEnabled = true;
        int selectionVersion = ++_fileSelectionVersion;
        _decompilationCancellation?.Cancel();
        _nativeDisassemblyCancellation?.Cancel();
        var analysisCancellation = new CancellationTokenSource();
        _analysisCancellation?.Cancel();
        _analysisCancellation = analysisCancellation;
        SetBusy(true);
        AnalysisProgressBar.Value = 0;
        AnalysisProgressBar.Visibility = Visibility.Visible;
        AnalysisProgressText.Text = "0%";
        AnalysisProgressText.Visibility = Visibility.Visible;
        CancelAnalysisButton.Visibility = Visibility.Visible;
        CancelAnalysisButton.IsEnabled = true;
        SetStatus("StatusAnalyzing");
        AppendTerminal($"[{DateTime.Now:HH:mm:ss}] {T("StatusAnalyzing")} {path}");
        var progress = new Progress<AnalysisProgress>(
            value => UpdateAnalysisProgress(selectionVersion, value));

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
        ElfDependenciesGrid.ItemsSource = Array.Empty<string>();
        ElfDynamicSymbolsGrid.ItemsSource = Array.Empty<ElfDynamicSymbolInfo>();
        ElfRelocationsGrid.ItemsSource = Array.Empty<ElfRelocationInfo>();
        MachOSlicesGrid.ItemsSource = Array.Empty<MachOSliceInfo>();
        MachOLoadCommandsGrid.ItemsSource = Array.Empty<MachOLoadCommandInfo>();
        MachOSegmentsGrid.ItemsSource = Array.Empty<MachOSegmentInfo>();
        MachOSectionsGrid.ItemsSource = Array.Empty<MachOSectionInfo>();
        MachOSymbolsGrid.ItemsSource = Array.Empty<MachOSymbolInfo>();
        JavaInterfacesGrid.ItemsSource = Array.Empty<string>();
        JavaFieldsGrid.ItemsSource = Array.Empty<JavaMemberInfo>();
        JavaMethodsGrid.ItemsSource = Array.Empty<JavaMemberInfo>();
        JavaConstantPoolGrid.ItemsSource = Array.Empty<JavaConstantPoolInfo>();
        JavaAttributesGrid.ItemsSource = Array.Empty<JavaAttributeInfo>();
        JavaPseudocodeGrid.ItemsSource = Array.Empty<JavaMemberInfo>();
        JavaInstructionsGrid.ItemsSource = Array.Empty<JavaInstructionInfo>();
        JavaBasicBlocksGrid.ItemsSource = Array.Empty<JavaBasicBlockInfo>();
        JavaCallSitesGrid.ItemsSource = Array.Empty<JavaCallSiteInfo>();
        JavaStatusText.Text = T("JavaEmpty");
        PythonCodeObjectsGrid.ItemsSource = Array.Empty<PythonCodeObjectInfo>();
        PythonPseudocodeGrid.ItemsSource = Array.Empty<PythonCodeObjectInfo>();
        PythonInstructionsGrid.ItemsSource = Array.Empty<PythonInstructionInfo>();
        PythonBasicBlocksGrid.ItemsSource = Array.Empty<PythonBasicBlockInfo>();
        PythonCallSitesGrid.ItemsSource = Array.Empty<PythonCallSiteInfo>();
        PythonCodeStatusText.Text = T("PythonCodeEmpty");
        PythonBytecodeStatusText.Text = T("PythonBytecodeEmpty");
        PythonBytecodeDetailsText.Text = string.Empty;
        ElfSecurityFindingsGrid.ItemsSource = Array.Empty<ElfSecurityFinding>();
        BinaryStringsGrid.ItemsSource = Array.Empty<BinaryStringInfo>();
        BinaryStringsStatusText.Text = T("BinaryStringsEmpty");
        BinaryContentStatusText.Text = T("BinaryContentEmpty");
        ElfStatusText.Text = T("ElfEmpty");
        ElfSecurityStatusText.Text = T("ElfSecurityEmpty");
        MachOStatusText.Text = T("MachOEmpty");
        SourceFindingsGrid.ItemsSource = Array.Empty<SourceFinding>();
        ArchiveEntriesGrid.ItemsSource = Array.Empty<ArchiveEntryInfo>();
        ArchiveJavaClassesGrid.ItemsSource = Array.Empty<ArchiveClassInfo>();
        ArchiveJavaClassesStatusText.Text = T("ArchiveJavaClassesEmpty");
        ArchiveJavaCallGraphGrid.ItemsSource = Array.Empty<ArchiveJavaCallEdge>();
        ArchiveJavaCallGraphStatusText.Text = T("ArchiveJavaCallGraphEmpty");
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
            // Run parsing and native scanning away from the WPF dispatcher. Large files
            // can take a while to hash and inspect; the window must remain responsive.
            AnalysisResult result = await Task.Run(
                () => _analyzer.AnalyzeAsync(path, analysisCancellation.Token, progress),
                analysisCancellation.Token);
            if (selectionVersion != _fileSelectionVersion)
                return;

            _currentFilePath = result.FullPath;
            _currentAnalysisResult = result;
            UpdateFormatPanels(result);
            _currentFileIsManaged = result.IsManaged == true;
            bool isNativePeDisassemblable =
                result.DetectedFormat == "Windows Portable Executable (PE)" &&
                result.IsManaged == false &&
                (result.Architecture == "x64 (64-bit)" || result.Architecture == "x86 (32-bit)");
            _currentFileIsNativeDisassemblable =
                isNativePeDisassemblable || PortableNativeDisassembler.CanDisassemble(result);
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
            ElfDependenciesGrid.ItemsSource = result.Elf?.Dependencies ?? Array.Empty<string>();
            ElfDynamicSymbolsGrid.ItemsSource = result.Elf?.DynamicSymbols ?? Array.Empty<ElfDynamicSymbolInfo>();
            ElfRelocationsGrid.ItemsSource = result.Elf?.Relocations ?? Array.Empty<ElfRelocationInfo>();
            MachOSlicesGrid.ItemsSource = result.MachO?.Slices ?? Array.Empty<MachOSliceInfo>();
            MachOLoadCommandsGrid.ItemsSource = result.MachO?.LoadCommands ?? Array.Empty<MachOLoadCommandInfo>();
            MachOSegmentsGrid.ItemsSource = result.MachO?.Segments ?? Array.Empty<MachOSegmentInfo>();
            MachOSectionsGrid.ItemsSource = result.MachO?.Sections ?? Array.Empty<MachOSectionInfo>();
            MachOSymbolsGrid.ItemsSource = result.MachO?.Symbols ?? Array.Empty<MachOSymbolInfo>();
            JavaInterfacesGrid.ItemsSource = result.JavaClass?.Interfaces ?? Array.Empty<string>();
            JavaFieldsGrid.ItemsSource = result.JavaClass?.Fields ?? Array.Empty<JavaMemberInfo>();
            JavaMethodsGrid.ItemsSource = result.JavaClass?.Methods ?? Array.Empty<JavaMemberInfo>();
            JavaConstantPoolGrid.ItemsSource = result.JavaClass?.ConstantPool ?? Array.Empty<JavaConstantPoolInfo>();
            JavaAttributesGrid.ItemsSource = result.JavaClass?.Attributes ?? Array.Empty<JavaAttributeInfo>();
            JavaPseudocodeGrid.ItemsSource = result.JavaClass?.Methods.Where(method => !string.IsNullOrWhiteSpace(method.PseudoCode)).ToArray() ?? Array.Empty<JavaMemberInfo>();
            JavaInstructionsGrid.ItemsSource = result.JavaClass?.Instructions ?? Array.Empty<JavaInstructionInfo>();
            JavaBasicBlocksGrid.ItemsSource = result.JavaClass?.BasicBlocks ?? Array.Empty<JavaBasicBlockInfo>();
            JavaCallSitesGrid.ItemsSource = result.JavaClass?.CallSites ?? Array.Empty<JavaCallSiteInfo>();
            JavaExceptionHandlersGrid.ItemsSource = result.JavaClass?.ExceptionHandlers ?? Array.Empty<JavaExceptionHandlerInfo>();
            JavaResolvedCallGraphGrid.ItemsSource = result.JavaClass?.ResolvedCallGraph ?? Array.Empty<JavaResolvedCallInfo>();
            JavaStatusText.Text = result.JavaClass is { } javaClass
                ? string.Format(T("JavaSummary"), javaClass.ClassName, $"{javaClass.MajorVersion}.{javaClass.MinorVersion}",
                    javaClass.Fields.Count, javaClass.Methods.Count, javaClass.ConstantPool.Count,
                    javaClass.Instructions.Count, javaClass.BasicBlocks.Count, javaClass.CallSites.Count)
                : T("JavaEmpty");
            PythonBytecodeStatusText.Text = result.PythonBytecode is { } pythonBytecode
                ? string.Format(T("PythonBytecodeSummary"), pythonBytecode.PythonVersion,
                    pythonBytecode.MagicNumber, pythonBytecode.Flags, pythonBytecode.CacheMode)
                : T("PythonBytecodeEmpty");
            PythonBytecodeDetailsText.Text = result.PythonBytecode is { } pythonDetails
                ? string.Format(T("PythonBytecodeDetails"), pythonDetails.IsHashBased,
                    pythonDetails.CheckSource, pythonDetails.SourceHash ?? "—",
                    pythonDetails.SourceTimestamp?.ToString() ?? "—",
                    pythonDetails.SourceSize?.ToString() ?? "—",
                    pythonDetails.MarshalRootType, pythonDetails.MarshalPayloadBytes)
                : string.Empty;
            PythonCodeObjectsGrid.ItemsSource = result.PythonCode?.CodeObjects ?? Array.Empty<PythonCodeObjectInfo>();
            PythonPseudocodeGrid.ItemsSource = result.PythonCode?.CodeObjects.Where(item => !string.IsNullOrWhiteSpace(item.PseudoCode)).ToArray() ?? Array.Empty<PythonCodeObjectInfo>();
            PythonInstructionsGrid.ItemsSource = result.PythonCode?.Instructions ?? Array.Empty<PythonInstructionInfo>();
            PythonBasicBlocksGrid.ItemsSource = result.PythonCode?.BasicBlocks ?? Array.Empty<PythonBasicBlockInfo>();
            PythonExceptionHandlersGrid.ItemsSource = result.PythonCode?.ExceptionHandlers ?? Array.Empty<PythonExceptionHandlerInfo>();
            PythonCallSitesGrid.ItemsSource = result.PythonCode?.CallSites ?? Array.Empty<PythonCallSiteInfo>();
            PythonCodeStatusText.Text = result.PythonCode is { } pythonCode
                ? string.Format(T("PythonCodeSummary"), pythonCode.RootQualifiedName,
                    pythonCode.CodeObjects.Count, pythonCode.Instructions.Count, pythonCode.BasicBlocks.Count,
                    pythonCode.CallSites.Count, pythonCode.MarshalObjectsRead)
                : T("PythonCodeEmpty");
            ElfSecurityFindingsGrid.ItemsSource = result.Elf?.SecurityFindings ?? Array.Empty<ElfSecurityFinding>();
            ElfStatusText.Text = result.Elf is { } elf
                ? string.Format(T("ElfSummary"), elf.Sections.Count, elf.ProgramHeaders.Count)
                : T("ElfEmpty");
            ElfSecurityStatusText.Text = result.Elf is { } elfSecurity
                ? string.Format(T("ElfSecurityCount"), elfSecurity.SecurityFindings.Count)
                : T("ElfSecurityEmpty");
            MachOStatusText.Text = result.MachO is { } machO
                ? string.Format(T("MachOSummary"), machO.Class, machO.FileType, machO.Slices.Count,
                    machO.LoadCommands.Count, machO.Segments.Count, machO.Sections.Count, machO.Symbols.Count)
                : T("MachOEmpty");
            BinaryStringsGrid.ItemsSource = result.BinaryStrings?.Strings ?? Array.Empty<BinaryStringInfo>();
            BinaryStringsStatusText.Text = result.BinaryStrings is { } binaryStrings
                ? string.Format(T("BinaryStringsSummary"), binaryStrings.Strings.Count, binaryStrings.Engine,
                    binaryStrings.ScannedBytes, binaryStrings.Truncated ? T("BinaryStringsTruncated") : string.Empty)
                : T("BinaryStringsEmpty");
            BinaryContentStatusText.Text = result.BinaryStrings?.ContentProfile is { } contentProfile
                ? string.Format(T("BinaryContentProfile"), contentProfile.ShannonEntropyBits,
                    contentProfile.PrintablePercent, contentProfile.ZeroBytePercent)
                : T("BinaryContentEmpty");
            SourceFindingsGrid.ItemsSource = result.SourceFindings;
            ArchiveEntriesGrid.ItemsSource = result.ArchiveEntries;
            IReadOnlyList<ArchiveClassInfo> archiveClasses = result.ArchiveClasses ?? Array.Empty<ArchiveClassInfo>();
            ArchiveJavaClassesGrid.ItemsSource = archiveClasses;
            ArchiveJavaClassesStatusText.Text = archiveClasses.Count > 0
                ? string.Format(T("ArchiveJavaClassCount"), archiveClasses.Count)
                : T("ArchiveJavaClassesEmpty");
            IReadOnlyList<ArchiveJavaCallEdge> archiveJavaCallGraph =
                result.ArchiveJavaCallGraph ?? Array.Empty<ArchiveJavaCallEdge>();
            ArchiveJavaCallGraphGrid.ItemsSource = archiveJavaCallGraph;
            ArchiveJavaCallGraphStatusText.Text = archiveJavaCallGraph.Count > 0
                ? string.Format(T("ArchiveJavaCallGraphCount"), archiveJavaCallGraph.Count)
                : T("ArchiveJavaCallGraphEmpty");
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
        catch (OperationCanceledException) when (analysisCancellation.IsCancellationRequested)
        {
            if (selectionVersion == _fileSelectionVersion)
            {
                SetStatus("StatusAnalysisCancelled");
                AppendTerminal($"[{DateTime.Now:HH:mm:ss}] {T("StatusAnalysisCancelled")}");
            }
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
            {
                if (ReferenceEquals(_analysisCancellation, analysisCancellation))
                    _analysisCancellation = null;
                SetBusy(false);
                AnalysisProgressBar.Visibility = Visibility.Collapsed;
                AnalysisProgressText.Visibility = Visibility.Collapsed;
                CancelAnalysisButton.Visibility = Visibility.Collapsed;
                AnalysisProgressBar.Value = 0;
            }

            analysisCancellation.Dispose();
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
        _decompilationCancellation?.Cancel();
        var operationCancellation = new CancellationTokenSource();
        _decompilationCancellation = operationCancellation;

        // A decompilation result belongs to one immutable file-selection snapshot.
        _decompiledArtifact = null;
        DecompiledCodeText.Clear();
        SaveDecompiledButton.IsEnabled = false;

        SetBusy(true);
        DecompileButton.IsEnabled = false;
        NativeDisassembleButton.IsEnabled = false;
        DecompileStatusText.Text = T("StatusDecompiling");
        SetStatus("StatusDecompiling");
        AppendTerminal($"[{DateTime.Now:HH:mm:ss}] .NET decompilation started: {targetPath} [{sourceSha256}]");

        try
        {
            string source = await _dotNetDecompiler.DecompileAsync(targetPath, sourceSha256, operationCancellation.Token);
            if (!IsCurrentFileSelection(selectionVersion, targetPath, sourceSha256))
                return;

            // The input may have been replaced on disk while the decompiler was running.
            string verifiedSha256 = await ComputeFileSha256Async(targetPath, operationCancellation.Token);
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
        catch (OperationCanceledException) when (operationCancellation.IsCancellationRequested)
        {
            if (!_isClosing && IsCurrentFileSelection(selectionVersion, targetPath, sourceSha256))
            {
                DecompileStatusText.Text = T("DecompileReady");
                SetStatus("StatusAnalysisCancelled");
                AppendTerminal($"[{DateTime.Now:HH:mm:ss}] .NET decompilation cancelled.");
            }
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
            bool ownsOperation = ReferenceEquals(_decompilationCancellation, operationCancellation);
            if (ownsOperation)
                _decompilationCancellation = null;

            if (ownsOperation && !_isClosing && selectionVersion == _fileSelectionVersion)
            {
                DecompileButton.IsEnabled = _currentFileIsManaged;
                NativeDisassembleButton.IsEnabled = _currentFileIsNativeDisassemblable;
                SetBusy(false);
            }

            operationCancellation.Dispose();
        }
    }

    private bool IsCurrentFileSelection(int selectionVersion, string path, string sha256) =>
        selectionVersion == _fileSelectionVersion &&
        string.Equals(_currentFilePath, path, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(_currentSha256, sha256, StringComparison.OrdinalIgnoreCase);

    private bool IsCurrentDecompilation(DecompiledArtifact artifact) =>
        ReferenceEquals(_decompiledArtifact, artifact) &&
        IsCurrentFileSelection(artifact.SelectionVersion, artifact.SourcePath, artifact.SourceSha256);

    private static async Task<string> ComputeFileSha256Async(
        string path, CancellationToken cancellationToken = default)
    {
        await using var stream = new FileStream(
            path, FileMode.Open, FileAccess.Read, FileShare.Read,
            bufferSize: 128 * 1024,
            options: FileOptions.Asynchronous | FileOptions.SequentialScan);

        byte[] hash = await SHA256.HashDataAsync(stream, cancellationToken);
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
        _nativeDisassemblyCancellation?.Cancel();
        var operationCancellation = new CancellationTokenSource();
        _nativeDisassemblyCancellation = operationCancellation;

        SetBusy(true);
        NativeDisassembleButton.IsEnabled = false;
        DecompileButton.IsEnabled = false;
        SaveNativeDisassemblyButton.IsEnabled = false;
        NativeDisassemblyText.Clear();
        NativeDisassemblyStatusText.Text = T("StatusDisassembling");
        SetStatus("StatusDisassembling");
        AppendTerminal($"[{DateTime.Now:HH:mm:ss}] Native disassembly started: {targetPath}");

        try
        {
            string listing = analysis.DetectedFormat == "Windows Portable Executable (PE)"
                ? await _nativeDisassembler.DisassembleAsync(targetPath, analysis, operationCancellation.Token)
                : await _portableNativeDisassembler.DisassembleAsync(targetPath, analysis, operationCancellation.Token);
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
        catch (OperationCanceledException) when (operationCancellation.IsCancellationRequested)
        {
            if (!_isClosing && selectionVersion == _fileSelectionVersion)
            {
                NativeDisassemblyStatusText.Text = T("NativeReady");
                SetStatus("StatusAnalysisCancelled");
                AppendTerminal($"[{DateTime.Now:HH:mm:ss}] Native disassembly cancelled.");
            }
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
            bool ownsOperation = ReferenceEquals(_nativeDisassemblyCancellation, operationCancellation);
            if (ownsOperation)
                _nativeDisassemblyCancellation = null;

            if (ownsOperation && !_isClosing && selectionVersion == _fileSelectionVersion)
            {
                NativeDisassembleButton.IsEnabled = _currentFileIsNativeDisassemblable;
                DecompileButton.IsEnabled = _currentFileIsManaged;
                SetBusy(false);
            }

            operationCancellation.Dispose();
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

    private void UpdateAnalysisProgress(int selectionVersion, AnalysisProgress progress)
    {
        if (selectionVersion != _fileSelectionVersion || _analysisCancellation is null)
            return;

        double percentage = progress.Percentage;
        AnalysisProgressBar.Value = percentage;
        AnalysisProgressText.Text = $"{percentage:0}%";
        StatusText.Text = string.Format(
            CultureInfo.CurrentCulture,
            T("ProgressStatus"),
            T(progress.Stage),
            percentage,
            FormatSize(progress.CompletedBytes),
            FormatSize(progress.TotalBytes));
    }

    private void CancelAnalysisButton_Click(object sender, RoutedEventArgs e)
    {
        if (_analysisCancellation is null && _projectSourceAnalysisCancellation is null)
            return;

        CancelAnalysisButton.IsEnabled = false;
        SetStatus("StatusCancelling");
        _analysisCancellation?.Cancel();
        _projectSourceAnalysisCancellation?.Cancel();
    }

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
    private sealed record UserPreferences(
        string Language = "en",
        string Theme = "aero",
        string Accent = "blue",
        double UiScale = 1.0,
        double SidebarWidth = 224);
    private sealed record AppearancePalette(
        string Canvas,
        string Surface,
        string Line,
        string Text,
        string Muted,
        string Secondary,
        string Soft,
        string Hover,
        string Selected,
        string SelectedText);
}
