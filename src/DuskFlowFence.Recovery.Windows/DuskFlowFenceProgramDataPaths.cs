namespace DuskFlowFence.Recovery.Windows;

public sealed record DuskFlowFenceProgramDataPaths
{
    public DuskFlowFenceProgramDataPaths(string rootDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(rootDirectory);
        if (!Path.IsPathFullyQualified(rootDirectory))
        {
            throw new ArgumentException(
                "The ProgramData root must be absolute.",
                nameof(rootDirectory));
        }

        RootDirectory = Path.GetFullPath(rootDirectory);
        StateDirectory = Path.Combine(RootDirectory, "state");
        SessionDirectory = Path.Combine(RootDirectory, "sessions");
        ConfigurationDirectory = Path.Combine(RootDirectory, "config");
        RecoveryJournalPath = Path.Combine(StateDirectory, "recovery.json");
        DnsCheckpointPath = Path.Combine(StateDirectory, "dns-checkpoint.json");
        ServiceReadinessPath = Path.Combine(StateDirectory, "service-readiness.json");
        FormalEvidencePath = Path.Combine(StateDirectory, "formal-evidence.json");
        FormalEvidenceRequestPath = Path.Combine(StateDirectory, "formal-evidence-request.json");
        SettingsPath = Path.Combine(ConfigurationDirectory, "settings.json");
        FingerprintKeyPath = Path.Combine(StateDirectory, "fingerprint-key.bin");
    }

    public string RootDirectory { get; }

    public string StateDirectory { get; }

    public string SessionDirectory { get; }

    public string ConfigurationDirectory { get; }

    public string RecoveryJournalPath { get; }

    public string DnsCheckpointPath { get; }

    public string ServiceReadinessPath { get; }

    public string FormalEvidencePath { get; }

    public string FormalEvidenceRequestPath { get; }

    public string SettingsPath { get; }

    public string FingerprintKeyPath { get; }

    public static DuskFlowFenceProgramDataPaths CreateDefault()
    {
        var programData = Environment.GetFolderPath(
            Environment.SpecialFolder.CommonApplicationData,
            Environment.SpecialFolderOption.DoNotVerify);
        if (string.IsNullOrWhiteSpace(programData)
            || !Path.IsPathFullyQualified(programData))
        {
            throw new InvalidOperationException(
                "Windows CommonApplicationData is unavailable.");
        }

        return new DuskFlowFenceProgramDataPaths(
            Path.Combine(programData, "DuskFlowFence"));
    }
}
