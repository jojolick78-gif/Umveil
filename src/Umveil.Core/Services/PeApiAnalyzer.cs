using Umveil.Core.Models;

namespace Umveil.Core.Services;

/// <summary>
/// Maps statically imported Windows APIs to review indicators.
/// An import does not prove the function is called or that the file is malicious.
/// </summary>
public sealed class PeApiAnalyzer
{
    private sealed record ApiRule(string Signal, string Category, string Explanation);

    private static readonly IReadOnlyDictionary<string, ApiRule> Rules =
        new Dictionary<string, ApiRule>(StringComparer.OrdinalIgnoreCase)
        {
            ["CreateProcessA"] = new("REVIEW", "Process launch",
                "Can start another process. This is common in installers, launchers and updaters."),
            ["CreateProcessW"] = new("REVIEW", "Process launch",
                "Can start another process. This is common in installers, launchers and updaters."),
            ["CreateProcessAsUserA"] = new("REVIEW", "Process launch",
                "Can start a process under a specified user token."),
            ["CreateProcessAsUserW"] = new("REVIEW", "Process launch",
                "Can start a process under a specified user token."),
            ["CreateProcessWithTokenW"] = new("REVIEW", "Process launch",
                "Can start a process using an access token."),
            ["CreateProcessWithLogonW"] = new("REVIEW", "Process launch",
                "Can start a process using supplied logon credentials."),
            ["ShellExecuteA"] = new("REVIEW", "Process launch",
                "Can ask the Windows shell to open a file, URL or application."),
            ["ShellExecuteW"] = new("REVIEW", "Process launch",
                "Can ask the Windows shell to open a file, URL or application."),
            ["ShellExecuteExA"] = new("REVIEW", "Process launch",
                "Can ask the Windows shell to execute or open a target."),
            ["ShellExecuteExW"] = new("REVIEW", "Process launch",
                "Can ask the Windows shell to execute or open a target."),
            ["WinExec"] = new("REVIEW", "Process launch",
                "Legacy API capable of launching a command or program."),
            ["system"] = new("REVIEW", "Process launch",
                "C runtime API capable of invoking a command interpreter."),
            ["_wsystem"] = new("REVIEW", "Process launch",
                "Wide-character C runtime API capable of invoking a command interpreter."),

            ["OpenProcess"] = new("REVIEW", "Cross-process access",
                "Can obtain a handle to another process; debuggers and management tools also use it."),
            ["ReadProcessMemory"] = new("REVIEW", "Cross-process access",
                "Can read another process memory when permissions allow."),
            ["WriteProcessMemory"] = new("REVIEW", "Cross-process memory",
                "Can write another process memory when permissions allow; this alone does not prove injection."),
            ["VirtualAllocEx"] = new("REVIEW", "Cross-process memory",
                "Can allocate memory in another process when permissions allow."),
            ["CreateRemoteThread"] = new("REVIEW", "Cross-process execution",
                "Can create a thread in another process; debuggers and instrumentation may use it."),
            ["NtCreateThreadEx"] = new("REVIEW", "Cross-process execution",
                "Native API capable of creating a thread in a target process."),
            ["RtlCreateUserThread"] = new("REVIEW", "Cross-process execution",
                "Native API capable of creating a thread in a target process."),
            ["QueueUserAPC"] = new("REVIEW", "Cross-process execution",
                "Can queue an APC to a thread; actual execution depends on thread state and context."),
            ["SetThreadContext"] = new("REVIEW", "Thread manipulation",
                "Can change a thread context; debuggers use this API as well."),

            ["VirtualAlloc"] = new("NOTICE", "Memory management",
                "Allocates virtual memory. Common in runtimes, games and native applications."),
            ["VirtualProtect"] = new("NOTICE", "Memory protection",
                "Changes memory-page protection. This can be legitimate runtime behavior."),
            ["NtProtectVirtualMemory"] = new("NOTICE", "Memory protection",
                "Native API that changes virtual-memory protection."),
            ["NtAllocateVirtualMemory"] = new("NOTICE", "Memory management",
                "Native API that allocates virtual memory."),

            ["WSAStartup"] = new("NOTICE", "Network communication",
                "Initializes the Winsock networking subsystem."),
            ["socket"] = new("NOTICE", "Network communication",
                "Creates a network socket."),
            ["connect"] = new("NOTICE", "Network communication",
                "Can initiate a socket connection."),
            ["send"] = new("NOTICE", "Network communication",
                "Can send data through a socket."),
            ["recv"] = new("NOTICE", "Network communication",
                "Can receive data through a socket."),
            ["getaddrinfo"] = new("NOTICE", "Network communication",
                "Resolves a host or service name."),
            ["InternetOpenA"] = new("NOTICE", "Network communication",
                "Initializes a WinINet session."),
            ["InternetOpenW"] = new("NOTICE", "Network communication",
                "Initializes a WinINet session."),
            ["InternetConnectA"] = new("NOTICE", "Network communication",
                "Can connect to an Internet service through WinINet."),
            ["InternetConnectW"] = new("NOTICE", "Network communication",
                "Can connect to an Internet service through WinINet."),
            ["HttpOpenRequestA"] = new("NOTICE", "Network communication",
                "Creates an HTTP request through WinINet."),
            ["HttpOpenRequestW"] = new("NOTICE", "Network communication",
                "Creates an HTTP request through WinINet."),
            ["HttpSendRequestA"] = new("NOTICE", "Network communication",
                "Sends an HTTP request through WinINet."),
            ["HttpSendRequestW"] = new("NOTICE", "Network communication",
                "Sends an HTTP request through WinINet."),
            ["WinHttpOpen"] = new("NOTICE", "Network communication",
                "Initializes a WinHTTP session."),
            ["WinHttpConnect"] = new("NOTICE", "Network communication",
                "Creates a WinHTTP connection context."),
            ["WinHttpSendRequest"] = new("NOTICE", "Network communication",
                "Sends an HTTP request through WinHTTP."),
            ["WinHttpReceiveResponse"] = new("NOTICE", "Network communication",
                "Receives an HTTP response through WinHTTP."),
            ["URLDownloadToFileA"] = new("NOTICE", "Network download",
                "Can download a URL into a local file."),
            ["URLDownloadToFileW"] = new("NOTICE", "Network download",
                "Can download a URL into a local file."),

            ["RegCreateKeyA"] = new("NOTICE", "Registry modification",
                "Can create a registry key."),
            ["RegCreateKeyW"] = new("NOTICE", "Registry modification",
                "Can create a registry key."),
            ["RegCreateKeyExA"] = new("NOTICE", "Registry modification",
                "Can create or open a registry key."),
            ["RegCreateKeyExW"] = new("NOTICE", "Registry modification",
                "Can create or open a registry key."),
            ["RegSetValueExA"] = new("NOTICE", "Registry modification",
                "Can write a registry value."),
            ["RegSetValueExW"] = new("NOTICE", "Registry modification",
                "Can write a registry value."),
            ["RegDeleteKeyA"] = new("NOTICE", "Registry modification",
                "Can delete a registry key."),
            ["RegDeleteKeyW"] = new("NOTICE", "Registry modification",
                "Can delete a registry key."),
            ["RegDeleteValueA"] = new("NOTICE", "Registry modification",
                "Can delete a registry value."),
            ["RegDeleteValueW"] = new("NOTICE", "Registry modification",
                "Can delete a registry value."),

            ["OpenSCManagerA"] = new("REVIEW", "Service management",
                "Opens the Service Control Manager database."),
            ["OpenSCManagerW"] = new("REVIEW", "Service management",
                "Opens the Service Control Manager database."),
            ["CreateServiceA"] = new("REVIEW", "Service management",
                "Can register a Windows service."),
            ["CreateServiceW"] = new("REVIEW", "Service management",
                "Can register a Windows service."),
            ["StartServiceA"] = new("REVIEW", "Service management",
                "Can start a registered Windows service."),
            ["StartServiceW"] = new("REVIEW", "Service management",
                "Can start a registered Windows service."),
            ["ChangeServiceConfig2A"] = new("REVIEW", "Service management",
                "Can modify extended Windows service configuration."),
            ["ChangeServiceConfig2W"] = new("REVIEW", "Service management",
                "Can modify extended Windows service configuration."),
            ["DeleteService"] = new("REVIEW", "Service management",
                "Can mark a Windows service for deletion."),

            ["IsDebuggerPresent"] = new("NOTICE", "Anti-analysis checks",
                "Checks whether the calling process is being debugged; also used by diagnostics."),
            ["CheckRemoteDebuggerPresent"] = new("NOTICE", "Anti-analysis checks",
                "Checks whether a process is being debugged; also used by diagnostics."),
            ["NtQueryInformationProcess"] = new("NOTICE", "Process inspection",
                "Queries process information; the meaning depends on the information class.")
        };

    public IReadOnlyList<PeApiIndicator> Analyze(IReadOnlyList<PeImportInfo> imports)
    {
        ArgumentNullException.ThrowIfNull(imports);

        var results = new List<PeApiIndicator>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (PeImportInfo import in imports)
        {
            string function = Rules.ContainsKey(import.Function)
                ? import.Function
                : NormalizeFunctionName(import.Function);
            if (!Rules.TryGetValue(function, out ApiRule? rule))
                continue;

            string identity = $"{rule.Category}\0{import.Library}\0{function}";
            if (!seen.Add(identity))
                continue;

            results.Add(new PeApiIndicator(
                rule.Signal,
                rule.Category,
                import.Library,
                import.Function,
                rule.Explanation));
        }

        return results;
    }

    private static string NormalizeFunctionName(string function)
    {
        if (string.IsNullOrWhiteSpace(function) || function.StartsWith("Ordinal #", StringComparison.OrdinalIgnoreCase))
            return string.Empty;

        string name = function;
        if (name.StartsWith("__imp_", StringComparison.OrdinalIgnoreCase))
            name = name[6..];
        else if (name.StartsWith('_'))
            name = name[1..];

        int decoration = name.LastIndexOf('@');
        if (decoration > 0 && decoration < name.Length - 1 &&
            name.AsSpan(decoration + 1).IndexOfAnyExceptInRange('0', '9') < 0)
        {
            name = name[..decoration];
        }

        return name;
    }
}
