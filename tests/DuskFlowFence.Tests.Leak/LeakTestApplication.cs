using System.Collections.Immutable;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using DuskFlowFence.Domain;
using DuskFlowFence.Ipc;
using DuskFlowFence.LeakTesting;
using DuskFlowFence.Recovery.Windows;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace DuskFlowFence.Tests.Leak;

[SupportedOSPlatform("windows")]
internal static partial class LeakTestApplication
{
    private const long MaximumPcapBytes = 512L * 1024 * 1024;
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
    };
    private static readonly JsonSerializerOptions FormalJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        NumberHandling = JsonNumberHandling.Strict,
        MaxDepth = 64,
        Converters = { new JsonStringEnumConverter() },
    };

    public static async Task<int> RunAsync(string[] args)
    {
        try
        {
            var options = LeakTestOptions.Parse(args);
            return options.Command switch
            {
                LeakTestCommand.Help => PrintHelp(),
                LeakTestCommand.ListComponents => await ListComponentsAsync().ConfigureAwait(false),
                LeakTestCommand.ValidateProvenance =>
                    await ValidateProvenanceAsync(options).ConfigureAwait(false),
                LeakTestCommand.Analyze => await AnalyzeAsync(options, Console.Out).ConfigureAwait(false),
                LeakTestCommand.Capture => await CaptureAsync(options).ConfigureAwait(false),
                _ => throw new InvalidOperationException("未知测试命令。"),
            };
        }
        catch (LeakTestUsageException exception)
        {
            Console.Error.WriteLine(exception.Message);
            Console.Error.WriteLine("运行 help 查看用法。");
            return 2;
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            Console.Error.WriteLine($"泄漏测试失败：{exception.Message}");
            return 3;
        }
    }

    private static int PrintHelp()
    {
        Console.WriteLine(
            """
            DuskFlowFence 真实机泄漏测试（需要 Windows 11；capture/list-components 需要管理员权限）

            1. 查询 PktMon 网卡组件 ID：
               DuskFlowFence.Tests.Leak.exe list-components

            2. 抓取指定校园网卡并自动分析：
               请把下列尖括号占位符替换为本次现场解析出的真实公网地址：
               DuskFlowFence.Tests.Leak.exe capture --output-dir D:\dff-evidence --build-manifest D:\candidate\candidate-manifest.json --payload-root D:\candidate\payload --v2rayn-exe D:\v2rayN\v2rayN.exe --v2rayn-version 7.23.4 --core-exe D:\v2rayN\bin\xray\xray.exe --core-kind xray --core-version 25.6.8 --campus-component 12 --mobile-component 17 --seconds 60 --campus-source 172.16.1.20 --mobile-source 192.168.43.20 --proxy-target <真实代理节点公网IPv4> --ipv6-target <真实公网IPv6> --direct-target <真实直连规则公网IPv4> --campus-dns-suffix <已配置校园内网后缀> --forbid <真实代理节点公网IPv4> --expect-mobile <真实代理节点公网IPv4> --doh-target 1.1.1.1 --forbid 1.1.1.1 --expect-mobile 1.1.1.1 --allow-campus-dns 172.16.0.53 --expect-campus 172.16.0.53 --expect-campus 172.16.206.150 --campus-prefix 172.16.0.0/12 --scenario wired-campus-wifi-mobile-xray

            3. 重新分析已有 PCAPNG：
               DuskFlowFence.Tests.Leak.exe analyze --pcap D:\dff-evidence\capture-campus.pcapng --pcap D:\dff-evidence\capture-mobile.pcapng --campus-source 172.16.1.20 --mobile-source 192.168.43.20 --forbid <真实代理节点公网IPv4> --expect-mobile <真实代理节点公网IPv4>

            4. 抓包前只校验构建与程序身份：
               DuskFlowFence.Tests.Leak.exe validate-provenance --build-manifest D:\candidate\local-validation-manifest.json --payload-root D:\candidate\payload --v2rayn-exe D:\v2rayN\v2rayN.exe --v2rayn-version 7.23.4 --core-exe D:\v2rayN\bin\xray\xray.exe --core-kind xray --core-version 25.6.8

            capture 的溯源参数：--build-manifest、--payload-root（含六个发布组件）、--v2rayn-exe、--v2rayn-version（首版固定 7.23.4）、--core-exe（可指逻辑 core 槽位；工具按受保护 journal 解析真实 backup）、--core-kind（xray 或 sing-box）、--core-version。
            capture 必须分别提供 --campus-component 与 --mobile-component；工具会从同一 ETL 按组件分别导出校园/手机 PCAPNG。可重复选项：--pcap（analyze 最多两个）、--campus-source、--mobile-source、--forbid（节点/DoH 测试 IP）、--allow-campus-dns、--expect-campus、--expect-mobile、--campus-prefix、--proxy-target、--ipv6-target、--direct-target。
            --doh-target 显式标记受控加密 DNS bootstrap IP；临时授权场景分别用 --expect-campus-proxy 与 --expect-campus-doh 标记校园正证据。
            正式 capture 禁止 --launch。PktMon 启动后，冻结工具通过仅 System/Administrators 可写的 ProgramData mailbox 请求 SCM Service 产生 Begin/Probe/End receipt；需要切节点、断开热点或点击退出的步骤会在窗口中提示。
            退出码：0 通过；1 检出泄漏/缺少预期校园流；2 参数错误；3 工具或抓包错误。
            """);
        return 0;
    }

    private static async Task<int> ListComponentsAsync()
    {
        EnsureAdministrator();
        var result = await PktmonRunner.RequireSuccessAsync(
            ["list", "--json"],
            CancellationToken.None).ConfigureAwait(false);
        Console.Write(result.StandardOutput);
        return 0;
    }

    private static async Task<int> ValidateProvenanceAsync(LeakTestOptions options)
    {
        EnsureAdministrator();
        var runtimeBinding = await CaptureRuntimeBindingSnapshotAsync(
            options,
            phase: "before",
            previous: null).ConfigureAwait(false);
        var realCorePath = runtimeBinding.Processes.Single(process =>
            process.Role == "realCore").ImagePath;
        var provenance = await CollectProvenanceAsync(options, realCorePath)
            .ConfigureAwait(false);
        Console.WriteLine(JsonSerializer.Serialize(provenance, JsonOptions));
        return 0;
    }

    private static async Task<int> CaptureAsync(LeakTestOptions options)
    {
        EnsureAdministrator();
        var outputRoot = options.OutputDirectory!;
        Directory.CreateDirectory(outputRoot);
        if ((File.GetAttributes(outputRoot) & FileAttributes.ReparsePoint) != 0)
        {
            throw new InvalidOperationException("输出目录不能是重解析点。");
        }

        var runDirectory = Path.Combine(
            outputRoot,
            $"{DateTimeOffset.UtcNow:yyyyMMdd-HHmmss}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(runDirectory);
        var etlPath = Path.Combine(runDirectory, "capture.etl");
        var campusPcapPath = Path.Combine(runDirectory, "capture-campus.pcapng");
        var mobilePcapPath = Path.Combine(runDirectory, "capture-mobile.pcapng");
        var componentPath = Path.Combine(runDirectory, "pktmon-components.json");
        var reportPath = Path.Combine(runDirectory, "report.json");
        var lifecycleReportPath = Path.Combine(runDirectory, "lifecycle-report.json");
        var serviceEvidencePath = Path.Combine(runDirectory, "service-evidence.json");
        var manifestPath = Path.Combine(runDirectory, "evidence-manifest.json");
        var components = await PktmonRunner.RequireSuccessAsync(
            ["list", "--json"],
            CancellationToken.None).ConfigureAwait(false);
        var componentRoles = ResolveComponentRoles(options, components.StandardOutput);
        await File.WriteAllTextAsync(componentPath, components.StandardOutput).ConfigureAwait(false);
        var runtimeBindingBefore = await CaptureRuntimeBindingSnapshotAsync(
            options,
            phase: "before",
            previous: null).ConfigureAwait(false);
        var realCorePath = runtimeBindingBefore.Processes.Single(process =>
            process.Role == "realCore").ImagePath;
        var candidateProvenance = await CollectProvenanceAsync(options, realCorePath)
            .ConfigureAwait(false);

        var started = false;
        FormalEvidenceCaptureSession? formalSession = null;
        try
        {
            var startArguments = new List<string>
            {
                "start",
                "--capture",
                "--comp",
            };
            startArguments.AddRange(options.ComponentIds.Select(static component =>
                component.ToString(CultureInfo.InvariantCulture)));
            startArguments.AddRange(
            [
                "--pkt-size",
                "0",
                "--file-name",
                etlPath,
                "--file-size",
                "128",
                "--log-mode",
                "circular",
            ]);
            await PktmonRunner.RequireSuccessAsync(
                startArguments,
                CancellationToken.None).ConfigureAwait(false);
            started = true;
            formalSession = new FormalEvidenceCaptureSession(
                options,
                runtimeBindingBefore.InstalledPayloadInventorySha256,
                TimeSpan.FromSeconds(options.DurationSeconds));
            await formalSession.BeginAsync().ConfigureAwait(false);
            Console.WriteLine(
                $"抓包和 Service evidence window 已开始；请在 {options.DurationSeconds} 秒内完成场景：{options.ScenarioLabel}");
            await ExecuteFormalScenarioAsync(
                formalSession,
                options,
                runtimeBindingBefore).ConfigureAwait(false);
        }
        finally
        {
            if (started)
            {
                try
                {
                    if (formalSession is not null)
                    {
                        await formalSession.CompleteAsync().ConfigureAwait(false);
                    }
                }
                finally
                {
                    try
                    {
                        await PktmonRunner.RequireSuccessAsync(
                            ["stop"],
                            CancellationToken.None).ConfigureAwait(false);
                    }
                    finally
                    {
                        formalSession?.DeleteMailbox();
                    }
                }
            }
        }

        if (formalSession is null)
        {
            throw new InvalidOperationException("Service formal evidence session 未启动。 ");
        }
        await formalSession.ExportAsync(serviceEvidencePath).ConfigureAwait(false);

        await PktmonRunner.RequireSuccessAsync(
            [
                "etl2pcap",
                etlPath,
                "--out",
                campusPcapPath,
                "--component-id",
                options.CampusComponentId!.Value.ToString(CultureInfo.InvariantCulture),
            ],
            CancellationToken.None).ConfigureAwait(false);
        await PktmonRunner.RequireSuccessAsync(
            [
                "etl2pcap",
                etlPath,
                "--out",
                mobilePcapPath,
                "--component-id",
                options.MobileComponentId!.Value.ToString(CultureInfo.InvariantCulture),
            ],
            CancellationToken.None).ConfigureAwait(false);
        var analyzeOptions = options with
        {
            PcapPaths = [campusPcapPath, mobilePcapPath],
        };
        await using (var reportWriter = new StreamWriter(
            reportPath,
            append: false,
            System.Text.Encoding.UTF8))
        {
            _ = await AnalyzeAsync(analyzeOptions, reportWriter).ConfigureAwait(false);
        }

        var report = await ReadAndAnalyzeAsync(analyzeOptions).ConfigureAwait(false);
        var lifecycleCheck = IsRestoreLifecycleScenario(options.ScenarioLabel)
            ? "verify-idle"
            : "none";
        var lifecyclePassed = lifecycleCheck == "none"
            || await CaptureVerifyIdleLifecycleAsync(
                options.PayloadRoot!,
                lifecycleReportPath).ConfigureAwait(false);
        var capturePassed = report.Passed
            && report.ParsedPacketCount > 0
            && lifecyclePassed
            && formalSession.Passed;
        var runtimeBindingAfter = await CaptureRuntimeBindingSnapshotAsync(
            options,
            phase: "after",
            previous: runtimeBindingBefore).ConfigureAwait(false);
        if (string.Equals(
                options.ScenarioLabel,
                "service-restart-journal-first",
                StringComparison.Ordinal)
            && (runtimeBindingBefore.Processes.Single(process =>
                    process.Role == "service").ProcessId
                == runtimeBindingAfter.Processes.Single(process =>
                    process.Role == "service").ProcessId
                || string.Equals(
                    runtimeBindingBefore.Journal.TransactionId,
                    runtimeBindingAfter.Journal.TransactionId,
                    StringComparison.OrdinalIgnoreCase)))
        {
            throw new InvalidOperationException(
                "service-restart-journal-first 必须同时观察到 Service PID 变化与新恢复事务；受信 readiness marker 才能证明旧 journal 在 IPC 发布前已恢复。");
        }
        if (string.Equals(
                options.ScenarioLabel,
                "node-switch-subscription-xray",
                StringComparison.Ordinal))
        {
            var beforeCore = runtimeBindingBefore.Processes.Single(process =>
                process.Role == "realCore");
            var afterCore = runtimeBindingAfter.Processes.Single(process =>
                process.Role == "realCore");
            if (beforeCore.ProcessId == afterCore.ProcessId
                && beforeCore.StartedAt == afterCore.StartedAt)
            {
                throw new InvalidOperationException(
                    "node-switch-subscription-xray 未观察到受监督 core PID/StartedAt 变化，普通单节点流量不能冒充节点切换。");
            }
        }
        var provenance = new
        {
            duskFlowFence = candidateProvenance.DuskFlowFence,
            v2rayN = candidateProvenance.V2rayN,
            core = candidateProvenance.Core,
            operatingSystem = candidateProvenance.OperatingSystem,
            evidenceTool = candidateProvenance.EvidenceTool,
            runtimeBindingBefore,
            runtimeBindingAfter,
        };
        var evidenceFiles = new List<object>
        {
            await DescribeFileAsync(etlPath).ConfigureAwait(false),
            await DescribeFileAsync(campusPcapPath).ConfigureAwait(false),
            await DescribeFileAsync(mobilePcapPath).ConfigureAwait(false),
            await DescribeFileAsync(componentPath).ConfigureAwait(false),
            await DescribeFileAsync(reportPath).ConfigureAwait(false),
            await DescribeFileAsync(serviceEvidencePath).ConfigureAwait(false),
        };
        if (lifecycleCheck == "verify-idle")
        {
            evidenceFiles.Add(
                await DescribeFileAsync(lifecycleReportPath).ConfigureAwait(false));
        }
        var expectedCampusDestinations = options.ExpectedCampusDestinations
            .Union(options.AuthorizedCampusProxyDestinations)
            .Union(options.AuthorizedCampusDohDestinations)
            .ToArray();
        var manifest = new
        {
            schemaVersion = 2,
            options.ScenarioLabel,
            componentIds = options.ComponentIds,
            componentRoles,
            capturedAt = DateTimeOffset.UtcNow,
            result = capturePassed ? "passed" : "failed",
            provenance,
            assertions = new
            {
                campusSourceCount = options.CampusSources.Count,
                mobileSourceCount = options.MobileSources.Count,
                forbiddenDestinationCount = options.ForbiddenDestinations.Count,
                expectedCampusDestinationCount = expectedCampusDestinations.Length,
                expectedMobileDestinationCount = options.ExpectedMobileDestinations.Count,
                authorizedCampusProxyDestinationCount =
                    options.AuthorizedCampusProxyDestinations.Count,
                authorizedCampusDohDestinationCount =
                    options.AuthorizedCampusDohDestinations.Count,
                dohTargetCount = options.DohTargets.Count,
                proxyTargetCount = options.ProxyTargets.Count,
                ipv6TargetCount = options.Ipv6Targets.Count,
                directTargetCount = options.DirectTargets.Count,
                campusSources = NormalizeAddresses(options.CampusSources),
                mobileSources = NormalizeAddresses(options.MobileSources),
                forbiddenDestinations = NormalizeAddresses(options.ForbiddenDestinations),
                allowedCampusDns = NormalizeAddresses(options.AllowedCampusDns),
                expectedCampusDestinations = NormalizeAddresses(expectedCampusDestinations),
                expectedMobileDestinations = NormalizeAddresses(
                    options.ExpectedMobileDestinations),
                authorizedCampusProxyDestinations = NormalizeAddresses(
                    options.AuthorizedCampusProxyDestinations),
                authorizedCampusDohDestinations = NormalizeAddresses(
                    options.AuthorizedCampusDohDestinations),
                dohTargets = NormalizeAddresses(options.DohTargets),
                proxyTargets = NormalizeAddresses(options.ProxyTargets),
                ipv6Targets = NormalizeAddresses(options.Ipv6Targets),
                directTargets = NormalizeAddresses(options.DirectTargets),
                campusDnsSuffix = options.CampusDnsSuffix,
                campusBeaconUri = options.CampusBeaconUri,
                campusInternalPrefixes = options.CampusInternalPrefixValues
                    .Order(StringComparer.Ordinal)
                    .ToArray(),
                lifecycleCheck,
            },
            files = evidenceFiles,
            note = "PCAPNG 只包含指定 PktMon 组件；校园侧执行禁止项判定，手机侧必须观察到每个 --expect-mobile 目标，二者共同构成双出口证据。",
        };
        await File.WriteAllTextAsync(
            manifestPath,
            JsonSerializer.Serialize(manifest, JsonOptions)).ConfigureAwait(false);
        Console.WriteLine($"证据目录：{runDirectory}");
        Console.WriteLine(capturePassed
            ? "结果：通过"
            : $"结果：失败，发现 {report.ViolationCount} 项或抓包为空");
        return capturePassed ? 0 : 1;
    }

    private static async Task<int> AnalyzeAsync(
        LeakTestOptions options,
        TextWriter writer)
    {
        var report = await ReadAndAnalyzeAsync(options).ConfigureAwait(false);
        await writer.WriteLineAsync(JsonSerializer.Serialize(report, JsonOptions)).ConfigureAwait(false);
        return report.Passed && report.ParsedPacketCount > 0 ? 0 : 1;
    }

    private static async ValueTask<LeakEvidenceReport> ReadAndAnalyzeAsync(
        LeakTestOptions options)
    {
        var packets = new List<CapturedPacket>();
        foreach (var pcapPath in options.PcapPaths)
        {
            var info = new FileInfo(pcapPath);
            if (!info.Exists
                || info.Length is <= 0 or > MaximumPcapBytes
                || (info.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new InvalidOperationException(
                    $"PCAPNG 文件缺失、过大或是重解析点：{pcapPath}");
            }

            await using var stream = new FileStream(
                pcapPath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read,
                64 * 1024,
                FileOptions.SequentialScan | FileOptions.Asynchronous);
            packets.AddRange(await Task.Run(() => PcapNgPacketReader.Read(stream))
                .ConfigureAwait(false));
        }
        return LeakEvidenceAnalyzer.Analyze(
            options.ScenarioLabel,
            packets,
            options.ToPolicy());
    }

    private static object ResolveComponentRoles(
        LeakTestOptions options,
        string pktmonJson)
    {
        using var document = JsonDocument.Parse(
            pktmonJson,
            new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 64,
            });
        var campus = ResolveComponentRole(
            "campus",
            options.CampusComponentId!.Value,
            options.CampusSources,
            document.RootElement);
        var mobile = ResolveComponentRole(
            "mobile",
            options.MobileComponentId!.Value,
            options.MobileSources,
            document.RootElement);
        if (string.Equals(campus.InterfaceId, mobile.InterfaceId, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                "校园与手机 PktMon 组件不能绑定到同一个 Windows 网络接口。");
        }

        return new { campus, mobile };
    }

    private static async ValueTask<RuntimeBindingSnapshot> CaptureRuntimeBindingSnapshotAsync(
        LeakTestOptions options,
        string phase,
        RuntimeBindingSnapshot? previous)
    {
        var servicePid = QueryDuskFlowFenceServiceProcessId();
        var servicePath = GetProcessImagePath(servicePid, out var serviceStartedAt);
        var serviceDirectory = Path.GetDirectoryName(servicePath)
            ?? throw new InvalidOperationException("SCM Service 映像目录无效。");
        var installedRoot = Directory.GetParent(serviceDirectory)?.FullName
            ?? throw new InvalidOperationException("无法从 SCM Service 映像确定安装根目录。");
        if (!PathsEqual(
                servicePath,
                Path.Combine(installedRoot, "Service", "DuskFlowFence.Service.exe")))
        {
            throw new InvalidOperationException(
                "SCM Service 映像不在 DuskFlowFence 安装树的 Service 槽位。");
        }

        var service = await CaptureRequiredProcessAsync(
            "service",
            servicePath,
            await CandidateHashAsync(options, "Service/DuskFlowFence.Service.exe")
                .ConfigureAwait(false),
            "Service/DuskFlowFence.Service.exe",
            servicePid).ConfigureAwait(false);
        if (service.StartedAt != serviceStartedAt)
        {
            throw new InvalidOperationException("SCM Service PID 生命周期在身份采集期间发生变化。");
        }
        var readiness = await ReadServiceReadinessAsync(service).ConfigureAwait(false);
        var candidateServiceVersion = FileVersionInfo.GetVersionInfo(Path.Combine(
            options.PayloadRoot!,
            "Service",
            "DuskFlowFence.Service.exe")).FileVersion;
        if (string.IsNullOrWhiteSpace(candidateServiceVersion)
            || !string.Equals(
                readiness.ServiceVersion,
                candidateServiceVersion,
                StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                "readiness marker 的 ServiceVersion 与候选 Service FileVersion 不一致。");
        }
        var installedPayloadInventorySha256 =
            await VerifyInstalledPayloadInventoryAsync(options, installedRoot)
                .ConfigureAwait(false);
        var restoredAfter = phase == "after"
            && IsRestoreLifecycleScenario(options.ScenarioLabel);
        if (restoredAfter)
        {
            if (previous is null || previous.State != "activeProtection")
            {
                throw new InvalidOperationException("恢复后快照缺少对应的保护中快照。");
            }
            await VerifyRestoredRuntimeAsync(options, installedRoot, previous)
                .ConfigureAwait(false);
            return new RuntimeBindingSnapshot(
                DateTimeOffset.UtcNow,
                "restoredIdle",
                installedRoot,
                installedPayloadInventorySha256,
                readiness,
                RuntimeJournalEvidence.Absent,
                [service]);
        }

        var active = await ReadActiveRuntimeAsync(options, installedRoot)
            .ConfigureAwait(false);
        var processes = new List<LiveProcessIdentity> { service };
        processes.Add(await CaptureRequiredProcessAsync(
            "app",
            Path.Combine(installedRoot, "App", "DuskFlowFence.App.exe"),
            await CandidateHashAsync(options, "App/DuskFlowFence.App.exe")
                .ConfigureAwait(false),
            "App/DuskFlowFence.App.exe").ConfigureAwait(false));
        foreach (var child in active.Journal.ManagedChildren)
        {
            var role = child.Kind switch
            {
                "DirectRelay" => "directRelay",
                "DnsBroker" => "dnsBroker",
                _ => throw new InvalidOperationException(
                    $"恢复 journal 含未知受管 helper：{child.Kind}"),
            };
            var childIdentity = await CaptureRequiredProcessAsync(
                role,
                child.ImagePath,
                child.Sha256,
                child.CandidatePayloadPath,
                child.ProcessId).ConfigureAwait(false);
            if (childIdentity.StartedAt != child.StartedAt)
            {
                throw new InvalidOperationException(
                    $"journal 的 {child.Kind} PID 生命周期与当前进程不一致。");
            }
            processes.Add(childIdentity);
        }
        processes.Add(await CaptureRequiredProcessAsync(
            "coreShim",
            active.Journal.CoreSwap.CorePath,
            active.Journal.CoreSwap.AppliedSha256,
            "CoreShim/DuskFlowFence.CoreShim.exe").ConfigureAwait(false));

        var v2rayNPath = RequireRegularFile(options.V2rayNExecutablePath!, "v2rayN 程序");
        processes.Add(await CaptureRequiredProcessAsync(
            "v2rayN",
            v2rayNPath,
            await ComputeSha256Async(v2rayNPath).ConfigureAwait(false),
            "external/v2rayN.exe").ConfigureAwait(false));
        processes.Add(await CaptureRequiredProcessAsync(
            "realCore",
            active.Journal.CoreSwap.BackupPath,
            active.Journal.CoreSwap.BaselineSha256,
            string.Equals(options.CoreKind, "xray", StringComparison.OrdinalIgnoreCase)
                ? "external/xray.exe"
                : "external/sing-box.exe").ConfigureAwait(false));

        if (phase == "after"
            && string.Equals(
                options.ScenarioLabel,
                "service-restart-journal-first",
                StringComparison.Ordinal)
            && previous is not null)
        {
            foreach (var oldProcess in previous.Processes.Where(static process =>
                         process.Role is "service" or "coreShim" or "realCore"
                             or "dnsBroker" or "directRelay"))
            {
                if (IsSameProcessAlive(oldProcess))
                {
                    throw new InvalidOperationException(
                        $"服务重启后旧进程 lifetime 仍存活：{oldProcess.Role}");
                }
            }
            if (string.Equals(
                    previous.Journal.WfpSessionKey,
                    active.Journal.WfpSessionKey,
                    StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    "服务重启后 WFP session generation 未变化。");
            }
        }

        return new RuntimeBindingSnapshot(
            DateTimeOffset.UtcNow,
            "activeProtection",
            installedRoot,
            installedPayloadInventorySha256,
            readiness,
            active.Journal,
            processes.OrderBy(static process => process.Role, StringComparer.Ordinal).ToArray());
    }

    private static async ValueTask<(RuntimeJournalEvidence Journal, string CorePath)>
        ReadActiveRuntimeAsync(LeakTestOptions options, string installedRoot)
    {
        var journalPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "DuskFlowFence",
            "state",
            "recovery.json");
        using var document = await ReadStrictJsonAsync(journalPath, 1024 * 1024)
            .ConfigureAwait(false);
        var root = document.RootElement;
        RequireExactJsonProperties(
            root,
            "schemaVersion",
            "transactionId",
            "sessionNonce",
            "revision",
            "stage",
            "createdAt",
            "updatedAt",
            "baseline",
            "applied",
            "events");
        if (RequireJsonInt64(root, "schemaVersion") != 1)
        {
            throw new InvalidOperationException("恢复 journal schemaVersion 不受支持。");
        }
        var transactionId = RequireJsonString(root, "transactionId");
        if (!Guid.TryParse(transactionId, out var transaction) || transaction == Guid.Empty)
        {
            throw new InvalidOperationException("恢复 journal transactionId 无效。");
        }
        var revision = RequireJsonInt64(root, "revision");
        var stage = RequireJsonInt64(root, "stage");
        if (revision < 0 || stage != 5)
        {
            throw new InvalidOperationException("实机证据只能在 Active recovery journal 下采集。");
        }

        var applied = RequireJsonObject(root, "applied");
        RequireExactJsonProperties(
            applied,
            "managedArtifacts",
            "childProcessIds",
            "wfpSessionKey",
            "requiresV2rayNRegeneration",
            "coreBinarySwap",
            "coreShimSessionFile",
            "wfpFilterIds",
            "managedChildProcesses");
        var swap = RequireJsonObject(applied, "coreBinarySwap");
        var wfpSessionKey = RequireJsonString(applied, "wfpSessionKey");
        if (!Guid.TryParse(wfpSessionKey, out var wfpSession) || wfpSession == Guid.Empty)
        {
            throw new InvalidOperationException("Active journal 缺少有效的 WFP session key。");
        }
        RequireExactJsonProperties(
            swap,
            "transactionId",
            "coreKind",
            "v2rayNVersion",
            "corePath",
            "backupPath",
            "baselineSha256",
            "appliedSha256",
            "stage",
            "writtenAtUtc",
            "currentSha256");
        var corePath = RequireJsonString(swap, "corePath");
        var backupPath = RequireJsonString(swap, "backupPath");
        var baselineHash = RequireSha256(swap, "baselineSha256");
        var appliedHash = RequireSha256(swap, "appliedSha256");
        if (!string.Equals(
                RequireJsonString(swap, "transactionId"),
                transaction.ToString("D"),
                StringComparison.OrdinalIgnoreCase)
            || !string.Equals(
                RequireJsonString(swap, "coreKind"),
                options.CoreKind,
                StringComparison.OrdinalIgnoreCase)
            || !string.Equals(
                RequireJsonString(swap, "v2rayNVersion"),
                options.V2rayNVersion,
                StringComparison.Ordinal)
            || !string.Equals(
                RequireJsonString(swap, "stage"),
                "Installed",
                StringComparison.Ordinal))
        {
            throw new InvalidOperationException("恢复 journal 的 core 类型或 swap 阶段不匹配。");
        }
        if (!PathsEqual(options.CoreExecutablePath!, corePath)
            && !PathsEqual(options.CoreExecutablePath!, backupPath))
        {
            throw new InvalidOperationException(
                "--core-exe 必须指向逻辑 core 槽位或 journal 记录的真实 core backup；证据不会按进程名猜测。");
        }

        var expectedShimHash = await CandidateHashAsync(
            options,
            "CoreShim/DuskFlowFence.CoreShim.exe").ConfigureAwait(false);
        if (!HashesEqual(appliedHash, expectedShimHash)
            || !HashesEqual(
                await ComputeSha256Async(RequireRegularFile(corePath, "CoreShim 槽位"))
                    .ConfigureAwait(false),
                expectedShimHash)
            || !HashesEqual(
                await ComputeSha256Async(RequireRegularFile(backupPath, "真实 core backup"))
                    .ConfigureAwait(false),
                baselineHash))
        {
            throw new InvalidOperationException(
                "journal 的 CoreShim/真实 core 哈希未绑定到候选 payload 与当前磁盘映像。");
        }

        var childrenElement = RequireJsonArray(applied, "managedChildProcesses");
        var children = new List<ManagedChildEvidence>();
        foreach (var element in childrenElement.EnumerateArray())
        {
            if (element.ValueKind != JsonValueKind.Object)
            {
                throw new InvalidOperationException("恢复 journal 的 helper 记录不是对象。");
            }
            RequireExactJsonProperties(
                element,
                "processId",
                "kind",
                "executablePath",
                "executableSha256",
                "startedAtUtc");
            var kind = RequireJsonString(element, "kind");
            var relativePath = kind switch
            {
                "DirectRelay" => "DirectRelay/DuskFlowFence.DirectRelay.exe",
                "DnsBroker" => "DnsBroker/DuskFlowFence.DnsBroker.exe",
                _ => throw new InvalidOperationException($"恢复 journal 含未知 helper：{kind}"),
            };
            var path = RequireJsonString(element, "executablePath");
            var pid = checked((int)RequireJsonInt64(element, "processId"));
            var hash = RequireSha256(element, "executableSha256");
            var startedAt = RequireJsonDateTimeOffset(element, "startedAtUtc");
            var expectedPath = Path.Combine(
                installedRoot,
                relativePath.Replace('/', Path.DirectorySeparatorChar));
            var candidateHash = await CandidateHashAsync(options, relativePath)
                .ConfigureAwait(false);
            if (pid <= 0 || !PathsEqual(path, expectedPath) || !HashesEqual(hash, candidateHash))
            {
                throw new InvalidOperationException(
                    $"journal 的 {kind} PID/path/hash 未绑定到已安装候选 payload。");
            }
            children.Add(new ManagedChildEvidence(
                kind,
                pid,
                startedAt,
                path,
                hash,
                relativePath));
        }
        if (children.Count != 2
            || children.Select(static child => child.Kind).Distinct(StringComparer.Ordinal).Count() != 2)
        {
            throw new InvalidOperationException("Active journal 必须恰好记录 DirectRelay 与 DnsBroker。");
        }

        return (new RuntimeJournalEvidence(
            true,
            transaction.ToString("D"),
            revision,
            stage,
            wfpSession.ToString("D"),
            new CoreSwapEvidence(corePath, backupPath, baselineHash, appliedHash),
            children.OrderBy(static child => child.Kind, StringComparer.Ordinal).ToArray()),
            backupPath);
    }

    private static async ValueTask VerifyRestoredRuntimeAsync(
        LeakTestOptions options,
        string installedRoot,
        RuntimeBindingSnapshot previous)
    {
        var journalPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "DuskFlowFence",
            "state",
            "recovery.json");
        if (File.Exists(journalPath))
        {
            throw new InvalidOperationException("应用退出/崩溃后 recovery journal 仍存在。");
        }
        foreach (var process in previous.Processes.Where(static process =>
                     process.Role is "app" or "coreShim" or "dnsBroker" or "directRelay"))
        {
            if (IsSameProcessAlive(process))
            {
                throw new InvalidOperationException($"恢复后受管进程仍存活：{process.Role}");
            }
        }
        var appPath = Path.Combine(installedRoot, "App", "DuskFlowFence.App.exe");
        var forbiddenInstalledProcesses = new[]
        {
            appPath,
            Path.Combine(installedRoot, "DnsBroker", "DuskFlowFence.DnsBroker.exe"),
            Path.Combine(installedRoot, "DirectRelay", "DuskFlowFence.DirectRelay.exe"),
        };
        if (forbiddenInstalledProcesses.Any(path => FindProcessIdsAtPath(path).Count != 0))
        {
            throw new InvalidOperationException(
                "应用退出/崩溃场景结束后 App 或受管 helper 仍在运行。");
        }
        var swap = previous.Journal.CoreSwap;
        var restoredHash = await ComputeSha256Async(
            RequireRegularFile(swap.CorePath, "恢复后的原始 core 槽位"))
            .ConfigureAwait(false);
        if (!HashesEqual(restoredHash, swap.BaselineSha256)
            || File.Exists(swap.BackupPath))
        {
            throw new InvalidOperationException(
                "应用退出/崩溃后 core 槽位未恢复基线，或临时真实-core backup 仍存在。");
        }
        _ = options;
    }

    private static async ValueTask<ServiceReadinessEvidence> ReadServiceReadinessAsync(
        LiveProcessIdentity service)
    {
        var markerPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "DuskFlowFence",
            "state",
            "service-readiness.json");
        using var document = await ReadStrictJsonAsync(markerPath, 16 * 1024)
            .ConfigureAwait(false);
        var root = document.RootElement;
        RequireExactJsonProperties(
            root,
            "schemaVersion",
            "instanceId",
            "processId",
            "processStartedAtUtc",
            "publishedAtUtc",
            "serviceVersion",
            "bootstrapRecovery",
            "ipcFirstInstanceOwned");
        var processStarted = RequireJsonDateTimeOffset(root, "processStartedAtUtc");
        var published = RequireJsonDateTimeOffset(root, "publishedAtUtc");
        var now = DateTimeOffset.UtcNow;
        var instanceId = RequireJsonString(root, "instanceId");
        if (RequireJsonInt64(root, "schemaVersion") != 1
            || !Guid.TryParse(instanceId, out var instance) || instance == Guid.Empty
            || RequireJsonInt64(root, "processId") != service.ProcessId
            || processStarted != service.StartedAt
            || published < processStarted
            || published > now.AddSeconds(2)
            || !string.Equals(
                RequireJsonString(root, "bootstrapRecovery"),
                "Clean",
                StringComparison.Ordinal)
            || !RequireJsonBoolean(root, "ipcFirstInstanceOwned"))
        {
            throw new InvalidOperationException(
                "Service readiness marker 未证明当前 SCM PID 已完成 durable recovery 并持有首个 IPC 实例。");
        }
        return new ServiceReadinessEvidence(
            instance.ToString("D"),
            service.ProcessId,
            processStarted,
            published,
            RequireJsonString(root, "serviceVersion"),
            "Clean",
            true);
    }

    private static async ValueTask<LiveProcessIdentity> CaptureRequiredProcessAsync(
        string role,
        string imagePath,
        string expectedHash,
        string expectedIdentity,
        int? expectedProcessId = null)
    {
        var fullPath = RequireRegularFile(imagePath, $"运行中 {role}");
        var hash = await ComputeSha256Async(fullPath).ConfigureAwait(false);
        if (!HashesEqual(hash, expectedHash))
        {
            throw new InvalidOperationException($"运行中 {role} 映像哈希与预期身份不符。");
        }
        var pids = FindProcessIdsAtPath(fullPath);
        if (expectedProcessId is not null)
        {
            pids = pids.Where(pid => pid == expectedProcessId.Value).ToList();
        }
        if (pids.Count != 1)
        {
            throw new InvalidOperationException(
                $"必须恰好有一个运行中的 {role} 映像，实际 {pids.Count} 个。");
        }
        var pid = pids[0];
        var confirmedPath = GetProcessImagePath(pid, out var startedAt);
        if (!PathsEqual(confirmedPath, fullPath))
        {
            throw new InvalidOperationException($"{role} PID 在身份确认期间发生变化。");
        }
        return new LiveProcessIdentity(
            role,
            pid,
            startedAt,
            fullPath,
            new FileInfo(fullPath).Length,
            hash,
            expectedIdentity);
    }

    private static List<int> FindProcessIdsAtPath(string path)
    {
        var result = new List<int>();
        foreach (var process in Process.GetProcesses())
        {
            using (process)
            {
                try
                {
                    if (!process.HasExited
                        && process.MainModule?.FileName is { } candidate
                        && PathsEqual(candidate, path))
                    {
                        result.Add(process.Id);
                    }
                }
                catch (Exception exception) when (
                    exception is InvalidOperationException or
                    System.ComponentModel.Win32Exception)
                {
                    // Processes outside the test identity are irrelevant.
                }
            }
        }
        return result;
    }

    private static string GetProcessImagePath(int processId, out DateTimeOffset startedAt)
    {
        using var process = Process.GetProcessById(processId);
        var path = process.MainModule?.FileName
            ?? throw new InvalidOperationException($"PID {processId} 映像路径不可用。");
        startedAt = process.StartTime.ToUniversalTime();
        if (process.HasExited || process.StartTime.ToUniversalTime() != startedAt.UtcDateTime)
        {
            throw new InvalidOperationException($"PID {processId} 生命周期在读取期间发生变化。");
        }
        return Path.GetFullPath(path);
    }

    private static bool IsSameProcessAlive(LiveProcessIdentity expected)
    {
        try
        {
            var path = GetProcessImagePath(expected.ProcessId, out var startedAt);
            return startedAt == expected.StartedAt && PathsEqual(path, expected.ImagePath);
        }
        catch (Exception exception) when (
            exception is ArgumentException or InvalidOperationException or
            System.ComponentModel.Win32Exception)
        {
            return false;
        }
    }

    private static async ValueTask<string> CandidateHashAsync(
        LeakTestOptions options,
        string relativePath)
    {
        return await ComputeSha256Async(RequireRegularFile(
            Path.Combine(
                options.PayloadRoot!,
                relativePath.Replace('/', Path.DirectorySeparatorChar)),
            $"候选 payload {relativePath}")).ConfigureAwait(false);
    }

    private static async ValueTask<string> VerifyInstalledPayloadInventoryAsync(
        LeakTestOptions options,
        string installedRoot)
    {
        var (candidateFiles, candidateDigest) = await DescribePayloadInventoryAsync(
            options.PayloadRoot!).ConfigureAwait(false);
        var expectedPaths = candidateFiles.Select(static file => file.Path)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var topLevel in candidateFiles
                     .Select(static file => file.Path.Split('/')[0])
                     .Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var installedTopLevel = Path.Combine(installedRoot, topLevel);
            if (!Directory.Exists(installedTopLevel))
            {
                throw new InvalidOperationException(
                    $"安装树缺少候选 payload 目录：{topLevel}");
            }
            foreach (var file in Directory.EnumerateFiles(
                         installedTopLevel,
                         "*",
                         SearchOption.AllDirectories))
            {
                var relative = Path.GetRelativePath(installedRoot, file).Replace('\\', '/');
                if (!expectedPaths.Contains(relative))
                {
                    throw new InvalidOperationException(
                        $"安装树的候选 payload 槽位含额外文件：{relative}");
                }
            }
        }

        var canonical = new StringBuilder();
        foreach (var expected in candidateFiles)
        {
            var path = RequireRegularFile(
                Path.Combine(
                    installedRoot,
                    expected.Path.Replace('/', Path.DirectorySeparatorChar)),
                $"已安装 payload {expected.Path}");
            var file = new FileInfo(path);
            var hash = await ComputeSha256Async(path).ConfigureAwait(false);
            if (file.Length != expected.Size || !HashesEqual(hash, expected.Sha256))
            {
                throw new InvalidOperationException(
                    $"已安装 payload 与候选冻结 inventory 不匹配：{expected.Path}");
            }
            canonical.Append(expected.Path)
                .Append('\t')
                .Append(file.Length.ToString(CultureInfo.InvariantCulture))
                .Append('\t')
                .Append(hash)
                .Append('\n');
        }
        var installedDigest = Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(canonical.ToString())));
        if (!HashesEqual(installedDigest, candidateDigest))
        {
            throw new InvalidOperationException(
                "已安装六组件递归 inventory digest 与候选 payload 不一致。");
        }
        return installedDigest;
    }

    private static bool PathsEqual(string left, string right) =>
        string.Equals(
            Path.GetFullPath(left),
            Path.GetFullPath(right),
            StringComparison.OrdinalIgnoreCase);

    private static bool HashesEqual(string left, string right) =>
        left.Length == 64 && right.Length == 64
        && CryptographicOperations.FixedTimeEquals(
            Convert.FromHexString(left),
            Convert.FromHexString(right));

    private static async ValueTask<JsonDocument> ReadStrictJsonAsync(
        string path,
        long maximumBytes)
    {
        var statePaths = DuskFlowFenceProgramDataPaths.CreateDefault();
        new WindowsServiceStateDirectorySecurity().Validate(statePaths);
        new WindowsProgramDataFileSecurity().Validate(path);
        ValidateProtectedFileOwner(path);
        var fullPath = RequireRegularFile(path, "受保护运行时状态");
        var info = new FileInfo(fullPath);
        if (info.Length is <= 0 || info.Length > maximumBytes)
        {
            throw new InvalidOperationException($"运行时状态文件大小无效：{fullPath}");
        }
        await using var stream = new FileStream(
            fullPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            16 * 1024,
            FileOptions.Asynchronous | FileOptions.SequentialScan);
        var document = await JsonDocument.ParseAsync(
            stream,
            new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 64,
            }).ConfigureAwait(false);
        EnsureUniqueJsonProperties(document.RootElement, "$");
        return document;
    }

    private static void ValidateProtectedFileOwner(string path)
    {
        var security = FileSystemAclExtensions.GetAccessControl(
            new FileInfo(Path.GetFullPath(path)),
            AccessControlSections.Owner);
        var owner = security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var administrators = new SecurityIdentifier(
            WellKnownSidType.BuiltinAdministratorsSid,
            null);
        if (owner is null || (!owner.Equals(system) && !owner.Equals(administrators)))
        {
            throw new InvalidOperationException(
                "受保护运行时状态文件具有不受信任的 owner。");
        }
    }

    private static void EnsureUniqueJsonProperties(JsonElement element, string path)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in element.EnumerateObject())
            {
                if (!names.Add(property.Name))
                {
                    throw new InvalidOperationException(
                        $"JSON 含重复属性：{path}.{property.Name}");
                }
                EnsureUniqueJsonProperties(property.Value, $"{path}.{property.Name}");
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            var index = 0;
            foreach (var item in element.EnumerateArray())
            {
                EnsureUniqueJsonProperties(item, $"{path}[{index++}]");
            }
        }
    }

    private static void RequireExactJsonProperties(
        JsonElement element,
        params string[] expected)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            throw new InvalidOperationException("JSON 值必须是对象。");
        }
        var actual = element.EnumerateObject().Select(static property => property.Name)
            .Order(StringComparer.Ordinal).ToArray();
        var sortedExpected = expected.Order(StringComparer.Ordinal).ToArray();
        if (!actual.SequenceEqual(sortedExpected, StringComparer.Ordinal))
        {
            throw new InvalidOperationException("运行时 JSON 属性集合与严格 schema 不匹配。");
        }
    }

    private static JsonElement RequireJsonObject(JsonElement parent, string name)
    {
        if (!parent.TryGetProperty(name, out var value)
            || value.ValueKind != JsonValueKind.Object)
        {
            throw new InvalidOperationException($"JSON 缺少对象属性 {name}。");
        }
        return value;
    }

    private static JsonElement RequireJsonArray(JsonElement parent, string name)
    {
        if (!parent.TryGetProperty(name, out var value)
            || value.ValueKind != JsonValueKind.Array)
        {
            throw new InvalidOperationException($"JSON 缺少数组属性 {name}。");
        }
        return value;
    }

    private static string RequireJsonString(JsonElement parent, string name)
    {
        if (!parent.TryGetProperty(name, out var value)
            || value.ValueKind != JsonValueKind.String
            || string.IsNullOrWhiteSpace(value.GetString()))
        {
            throw new InvalidOperationException($"JSON 缺少字符串属性 {name}。");
        }
        return value.GetString()!;
    }

    private static long RequireJsonInt64(JsonElement parent, string name)
    {
        if (!parent.TryGetProperty(name, out var value)
            || value.ValueKind != JsonValueKind.Number
            || !value.TryGetInt64(out var result))
        {
            throw new InvalidOperationException($"JSON 缺少整数属性 {name}。");
        }
        return result;
    }

    private static bool RequireJsonBoolean(JsonElement parent, string name)
    {
        if (!parent.TryGetProperty(name, out var value)
            || value.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            throw new InvalidOperationException($"JSON 缺少布尔属性 {name}。");
        }
        return value.GetBoolean();
    }

    private static DateTimeOffset RequireJsonDateTimeOffset(JsonElement parent, string name)
    {
        var value = RequireJsonString(parent, name);
        if (!DateTimeOffset.TryParse(
                value,
                CultureInfo.InvariantCulture,
                DateTimeStyles.RoundtripKind,
                out var result))
        {
            throw new InvalidOperationException($"JSON 时间属性 {name} 无效。");
        }
        return result;
    }

    private static string RequireSha256(JsonElement parent, string name)
    {
        var value = RequireJsonString(parent, name);
        if (value.Length != 64 || value.Any(static character => !Uri.IsHexDigit(character)))
        {
            throw new InvalidOperationException($"JSON SHA-256 属性 {name} 无效。");
        }
        return value.ToUpperInvariant();
    }

    private static async ValueTask<string> ComputeSha256Async(string path)
    {
        await using var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            64 * 1024,
            FileOptions.Asynchronous | FileOptions.SequentialScan);
        return Convert.ToHexString(
            await SHA256.HashDataAsync(stream).ConfigureAwait(false));
    }

    private static int QueryDuskFlowFenceServiceProcessId()
    {
        const uint scManagerConnect = 0x0001;
        const uint serviceQueryStatus = 0x0004;
        var manager = OpenSCManager(null, null, scManagerConnect);
        if (manager == IntPtr.Zero)
        {
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastPInvokeError());
        }

        try
        {
            var service = OpenService(manager, "DuskFlowFence", serviceQueryStatus);
            if (service == IntPtr.Zero)
            {
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastPInvokeError());
            }

            try
            {
                var status = new ServiceStatusProcess();
                if (!QueryServiceStatusEx(
                        service,
                        0,
                        ref status,
                        (uint)Marshal.SizeOf<ServiceStatusProcess>(),
                        out _)
                    || status.CurrentState != 4
                    || status.ProcessId == 0)
                {
                    throw new System.ComponentModel.Win32Exception(
                        Marshal.GetLastPInvokeError(),
                        "DuskFlowFence 服务未处于 Running 或无法读取 SCM PID。");
                }

                return checked((int)status.ProcessId);
            }
            finally
            {
                _ = CloseServiceHandle(service);
            }
        }
        finally
        {
            _ = CloseServiceHandle(manager);
        }
    }

    private sealed record LiveProcessIdentity(
        string Role,
        int ProcessId,
        DateTimeOffset StartedAt,
        string ImagePath,
        long Size,
        string Sha256,
        string ExpectedIdentity);

    private sealed record RuntimeBindingSnapshot(
        DateTimeOffset CapturedAt,
        string State,
        string InstalledRoot,
        string InstalledPayloadInventorySha256,
        ServiceReadinessEvidence ServiceReadiness,
        RuntimeJournalEvidence Journal,
        LiveProcessIdentity[] Processes);

    private sealed record ServiceReadinessEvidence(
        string InstanceId,
        int ProcessId,
        DateTimeOffset ProcessStartedAt,
        DateTimeOffset PublishedAt,
        string ServiceVersion,
        string BootstrapRecovery,
        bool IpcFirstInstanceOwned);

    private sealed record RuntimeJournalEvidence(
        bool Present,
        string TransactionId,
        long Revision,
        long Stage,
        string WfpSessionKey,
        CoreSwapEvidence CoreSwap,
        ManagedChildEvidence[] ManagedChildren)
    {
        internal static RuntimeJournalEvidence Absent { get; } = new(
            false,
            string.Empty,
            0,
            -1,
            string.Empty,
            new CoreSwapEvidence(string.Empty, string.Empty, string.Empty, string.Empty),
            []);
    }

    private sealed record CoreSwapEvidence(
        string CorePath,
        string BackupPath,
        string BaselineSha256,
        string AppliedSha256);

    private sealed record ManagedChildEvidence(
        string Kind,
        int ProcessId,
        DateTimeOffset StartedAt,
        string ImagePath,
        string Sha256,
        string CandidatePayloadPath);

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatusProcess
    {
        internal uint ServiceType;
        internal uint CurrentState;
        internal uint ControlsAccepted;
        internal uint Win32ExitCode;
        internal uint ServiceSpecificExitCode;
        internal uint CheckPoint;
        internal uint WaitHint;
        internal uint ProcessId;
        internal uint ServiceFlags;
    }

    [LibraryImport("advapi32.dll", EntryPoint = "OpenSCManagerW", SetLastError = true,
        StringMarshalling = StringMarshalling.Utf16)]
    private static partial IntPtr OpenSCManager(
        string? machineName,
        string? databaseName,
        uint desiredAccess);

    [LibraryImport("advapi32.dll", EntryPoint = "OpenServiceW", SetLastError = true,
        StringMarshalling = StringMarshalling.Utf16)]
    private static partial IntPtr OpenService(
        IntPtr manager,
        string serviceName,
        uint desiredAccess);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool QueryServiceStatusEx(
        IntPtr service,
        int infoLevel,
        ref ServiceStatusProcess status,
        uint bufferSize,
        out uint bytesNeeded);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseServiceHandle(IntPtr serviceHandle);

    private static ComponentRoleEvidence ResolveComponentRole(
        string role,
        uint componentId,
        IReadOnlyCollection<IPAddress> sourceAddresses,
        JsonElement pktmonRoot)
    {
        var sourceSet = sourceAddresses
            .Select(static address => address.ToString())
            .ToHashSet(StringComparer.Ordinal);
        var interfaces = NetworkInterface.GetAllNetworkInterfaces()
            .Where(networkInterface =>
            {
                if (networkInterface.NetworkInterfaceType is
                    NetworkInterfaceType.Loopback or
                    NetworkInterfaceType.Tunnel or
                    NetworkInterfaceType.Unknown)
                {
                    return false;
                }

                var current = networkInterface.GetIPProperties().UnicastAddresses
                    .Select(static address => address.Address)
                    .Where(IsRelevantUnicastAddress)
                    .Select(static address => address.ToString())
                    .ToHashSet(StringComparer.Ordinal);
                return sourceSet.Count > 0 && sourceSet.SetEquals(current);
            })
            .ToArray();
        if (interfaces.Length != 1 || interfaces[0].OperationalStatus != OperationalStatus.Up)
        {
            throw new InvalidOperationException(
                $"{role} 源地址必须唯一绑定到一个当前 Up 的物理 Windows 网络接口。");
        }

        var selected = interfaces[0];
        var hardware = ResolveHardwareAdapter(selected.Id);
        if (!hardware.HardwareInterface || hardware.Virtual)
        {
            throw new InvalidOperationException(
                $"{role} 接口必须是 Get-NetAdapter 证明的非虚拟硬件接口；TAP/Wintun/Hyper-V 不能作为物理出口证据。");
        }
        if (!ContainsPktmonComponentBinding(pktmonRoot, componentId, selected))
        {
            throw new InvalidOperationException(
                $"PktMon 组件 {componentId} 未绑定到 {role} Windows 网络接口 {selected.Id}。请重新运行 list-components。 ");
        }

        return new ComponentRoleEvidence(
            componentId,
            selected.Id,
            selected.Name,
            selected.Description,
            selected.NetworkInterfaceType.ToString(),
            hardware.HardwareInterface,
            hardware.Virtual,
            sourceSet.Order(StringComparer.Ordinal).ToArray());
    }

    private static HardwareAdapterEvidence ResolveHardwareAdapter(string interfaceId)
    {
        if (!Guid.TryParse(interfaceId, out var expectedGuid))
        {
            throw new InvalidOperationException("Windows 网络接口 GUID 无效。");
        }
        var powershellPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            "System32",
            "WindowsPowerShell",
            "v1.0",
            "powershell.exe");
        var startInfo = new ProcessStartInfo
        {
            FileName = RequireRegularFile(powershellPath, "Windows PowerShell"),
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        startInfo.ArgumentList.Add("-NoLogo");
        startInfo.ArgumentList.Add("-NoProfile");
        startInfo.ArgumentList.Add("-NonInteractive");
        startInfo.ArgumentList.Add("-Command");
        startInfo.ArgumentList.Add(
            "$ErrorActionPreference='Stop'; $g=[guid]$args[0]; "
            + "$a=@(Get-NetAdapter -IncludeHidden | Where-Object { $_.InterfaceGuid -eq $g }); "
            + "if($a.Count -ne 1){throw 'adapter identity not unique'}; "
            + "[ordered]@{interfaceGuid=$a[0].InterfaceGuid.ToString('D'); "
            + "hardwareInterface=[bool]$a[0].HardwareInterface; virtual=[bool]$a[0].Virtual} "
            + "| ConvertTo-Json -Compress");
        startInfo.ArgumentList.Add(expectedGuid.ToString("D"));
        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException("无法启动 Get-NetAdapter 身份查询。");
        var output = process.StandardOutput.ReadToEnd();
        var error = process.StandardError.ReadToEnd();
        process.WaitForExit();
        if (process.ExitCode != 0)
        {
            throw new InvalidOperationException(
                $"Get-NetAdapter 身份查询失败（{process.ExitCode}）：{error}");
        }
        using var document = JsonDocument.Parse(output);
        EnsureUniqueJsonProperties(document.RootElement, "$.netAdapter");
        RequireExactJsonProperties(
            document.RootElement,
            "interfaceGuid",
            "hardwareInterface",
            "virtual");
        if (!Guid.TryParse(
                RequireJsonString(document.RootElement, "interfaceGuid"),
                out var actualGuid)
            || actualGuid != expectedGuid)
        {
            throw new InvalidOperationException("Get-NetAdapter 返回了其他接口身份。");
        }
        return new HardwareAdapterEvidence(
            RequireJsonBoolean(document.RootElement, "hardwareInterface"),
            RequireJsonBoolean(document.RootElement, "virtual"));
    }

    private static bool ContainsPktmonComponentBinding(
        JsonElement element,
        uint componentId,
        NetworkInterface networkInterface)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var hasId = false;
            foreach (var property in element.EnumerateObject())
            {
                if (property.Name.Equals("Id", StringComparison.OrdinalIgnoreCase)
                    || property.Name.Equals("ComponentId", StringComparison.OrdinalIgnoreCase)
                    || property.Name.Equals("SecondaryId", StringComparison.OrdinalIgnoreCase))
                {
                    hasId |= property.Value.ValueKind == JsonValueKind.Number
                        && property.Value.TryGetUInt32(out var numericId)
                        && numericId == componentId;
                    hasId |= property.Value.ValueKind == JsonValueKind.String
                        && uint.TryParse(
                            property.Value.GetString(),
                            NumberStyles.None,
                            CultureInfo.InvariantCulture,
                            out var stringId)
                        && stringId == componentId;
                }
            }

            if (hasId)
            {
                var raw = element.GetRawText();
                var interfaceId = networkInterface.Id.Trim('{', '}');
                if ((!string.IsNullOrWhiteSpace(interfaceId)
                        && raw.Contains(interfaceId, StringComparison.OrdinalIgnoreCase))
                    || (!string.IsNullOrWhiteSpace(networkInterface.Name)
                        && raw.Contains(networkInterface.Name, StringComparison.OrdinalIgnoreCase))
                    || (!string.IsNullOrWhiteSpace(networkInterface.Description)
                        && raw.Contains(
                            networkInterface.Description,
                            StringComparison.OrdinalIgnoreCase)))
                {
                    return true;
                }
            }

            return element.EnumerateObject().Any(property =>
                ContainsPktmonComponentBinding(property.Value, componentId, networkInterface));
        }

        return element.ValueKind == JsonValueKind.Array
            && element.EnumerateArray().Any(item =>
                ContainsPktmonComponentBinding(item, componentId, networkInterface));
    }

    private sealed record ComponentRoleEvidence(
        uint ComponentId,
        string InterfaceId,
        string InterfaceName,
        string InterfaceDescription,
        string InterfaceType,
        bool HardwareInterface,
        bool Virtual,
        string[] SourceAddresses);

    private sealed record HardwareAdapterEvidence(
        bool HardwareInterface,
        bool Virtual);

    private static async Task ExecuteFormalScenarioAsync(
        FormalEvidenceCaptureSession session,
        LeakTestOptions options,
        RuntimeBindingSnapshot runtimeBefore)
    {
        static ProtectionState[] ProtectedStates() =>
            [ProtectionState.Protected, ProtectionState.CampusPublicDegraded];

        switch (options.ScenarioLabel)
        {
            case "wired-campus-wifi-mobile-xray":
            case "wifi-campus-usb-mobile-xray":
            case "wired-campus-wifi-mobile-sing-box":
                await session.ProbeWhenStateAsync("protected", ProtectedStates())
                    .ConfigureAwait(false);
                break;
            case "mobile-loss-blocked-xray":
                await session.ProbeWhenStateAsync("before-loss", ProtectedStates())
                    .ConfigureAwait(false);
                Console.WriteLine("请断开手机出口并在弹窗中选择“继续阻断”；工具将校验真实 App IPC receipt。 ");
                var blockedOutage = await session.WaitForBlockedTransitionAsync()
                    .ConfigureAwait(false);
                var blocking = await session.WaitForAcceptedIpcCommandAsync(
                    ClientCommandKind.ContinueBlocking,
                    requireRiskConfirmation: false,
                    blockedOutage).ConfigureAwait(false);
                await session.ProbeWhenStateAsync(
                    "blocked",
                    [ProtectionState.MobileLostBlocked],
                    expectedOutageId: blocking.OutageId).ConfigureAwait(false);
                break;
            case "mobile-loss-temporary-campus-override-xray":
                await session.ProbeWhenStateAsync("before-loss", ProtectedStates())
                    .ConfigureAwait(false);
                Console.WriteLine("请断开手机出口并完成二次风险确认；工具将校验 challenge 与 Authorize IPC receipt。 ");
                var overrideOutage = await session.WaitForBlockedTransitionAsync()
                    .ConfigureAwait(false);
                var authorization = await session.WaitForCampusAuthorizationAsync(
                        overrideOutage)
                    .ConfigureAwait(false);
                await session.ProbeWhenStateAsync(
                    "override",
                    [ProtectionState.CampusOverride],
                    expectedOutageId: authorization.OutageId).ConfigureAwait(false);
                break;
            case "mobile-restore-revokes-override-xray":
                await session.ProbeWhenStateAsync("before-loss", ProtectedStates())
                    .ConfigureAwait(false);
                Console.WriteLine("请断开手机出口并完成二次风险确认；工具将校验本 run 的 Authorize receipt。 ");
                var restoreOutage = await session.WaitForBlockedTransitionAsync()
                    .ConfigureAwait(false);
                var restoreAuthorization = await session.WaitForCampusAuthorizationAsync(
                        restoreOutage)
                    .ConfigureAwait(false);
                await session.ProbeWhenStateAsync(
                    "override",
                    [ProtectionState.CampusOverride],
                    expectedOutageId: restoreAuthorization.OutageId)
                    .ConfigureAwait(false);
                Console.WriteLine("请只恢复手机出口；工具将验证本次校园授权自动失效并重新进入 Protected。");
                await session.ProbeWhenStateAsync(
                    "restored",
                    ProtectedStates(),
                    requireNewGeneration: true)
                    .ConfigureAwait(false);
                break;
            case "node-switch-subscription-xray":
                await session.ProbeWhenStateAsync("before-switch", ProtectedStates())
                    .ConfigureAwait(false);
                Console.WriteLine("请切换到不同代理节点或更新订阅；工具正在等待新的 Service policy generation。");
                await session.ProbeWhenStateAsync(
                    "after-switch",
                    ProtectedStates(),
                    requireNewGeneration: true)
                    .ConfigureAwait(false);
                break;
            case "app-explicit-exit-restores":
                await session.ProbeWhenStateAsync("before-exit", ProtectedStates())
                    .ConfigureAwait(false);
                Console.WriteLine("请在 DuskFlowFence 托盘中点击退出；工具只接受 Service 记录的 ExplicitExit recovery receipt。");
                await session.WaitForRecoveryAsync(FormalRecoveryTriggerKind.ExplicitExit)
                    .ConfigureAwait(false);
                break;
            case "app-crash-restores":
                await session.ProbeWhenStateAsync("before-crash", ProtectedStates())
                    .ConfigureAwait(false);
                await KillExactProcessAsync(
                    runtimeBefore.Processes.Single(static process => process.Role == "app"),
                    "App crash").ConfigureAwait(false);
                await session.WaitForRecoveryAsync(FormalRecoveryTriggerKind.LeaseExpired)
                    .ConfigureAwait(false);
                break;
            case "service-restart-journal-first":
                await session.ProbeWhenStateAsync("before-restart", ProtectedStates())
                    .ConfigureAwait(false);
                var oldService = runtimeBefore.Processes.Single(static process =>
                    process.Role == "service");
                await KillExactProcessAsync(oldService, "SCM Service restart")
                    .ConfigureAwait(false);
                await WaitForReplacementServiceAsync(oldService, session.Deadline)
                    .ConfigureAwait(false);
                await session.ProbeWhenStateAsync(
                    "after-restart",
                    ProtectedStates(),
                    requireNewService: true)
                    .ConfigureAwait(false);
                break;
            default:
                throw new InvalidOperationException(
                    $"正式 capture 不接受未冻结的场景标签：{options.ScenarioLabel}");
        }
    }

    private static async Task KillExactProcessAsync(
        LiveProcessIdentity expected,
        string operation)
    {
        var actualPath = GetProcessImagePath(expected.ProcessId, out var actualStartedAt);
        if (actualStartedAt != expected.StartedAt
            || !PathsEqual(actualPath, expected.ImagePath))
        {
            throw new InvalidOperationException(
                $"{operation} 前 PID 生命周期或映像身份已变化，拒绝终止其他进程。 ");
        }

        using var process = Process.GetProcessById(expected.ProcessId);
        process.Kill(entireProcessTree: false);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
    }

    private static async Task WaitForReplacementServiceAsync(
        LiveProcessIdentity previous,
        DateTimeOffset deadline)
    {
        Exception? lastError = null;
        while (DateTimeOffset.UtcNow < deadline)
        {
            try
            {
                var processId = QueryDuskFlowFenceServiceProcessId();
                var imagePath = GetProcessImagePath(processId, out var startedAt);
                if (processId != previous.ProcessId
                    && startedAt > previous.StartedAt
                    && PathsEqual(imagePath, previous.ImagePath))
                {
                    return;
                }
            }
            catch (Exception exception) when (exception is
                InvalidOperationException or
                ArgumentException or
                System.ComponentModel.Win32Exception)
            {
                lastError = exception;
            }

            await Task.Delay(TimeSpan.FromMilliseconds(250)).ConfigureAwait(false);
        }

        throw new InvalidOperationException(
            "SCM 未在正式 capture 窗口内发布不同 PID/StartedAt 的同映像 Service。",
            lastError);
    }

    private sealed class FormalEvidenceCaptureSession
    {
        private readonly LeakTestOptions _options;
        private readonly string _candidatePayloadInventorySha256;
        private readonly DuskFlowFenceProgramDataPaths _paths;
        private readonly WindowsProgramDataFileSecurity _fileSecurity = new();
        private long _commandSequence;
        private long _lastPolicyEventSequence;
        private long _lastPolicyGeneration;
        private int _lastPolicyServiceProcessId;
        private long _lastAcceptedIpcEventSequence;
        private bool _begun;
        private bool _completed;
        private int _acceptedProbeCount;

        internal FormalEvidenceCaptureSession(
            LeakTestOptions options,
            string candidatePayloadInventorySha256,
            TimeSpan duration)
        {
            _options = options ?? throw new ArgumentNullException(nameof(options));
            if (candidatePayloadInventorySha256.Length != 64
                || candidatePayloadInventorySha256.Any(static character =>
                    !Uri.IsHexDigit(character)))
            {
                throw new InvalidOperationException(
                    "候选 payload inventory digest 无效，不能建立 formal evidence window。 ");
            }

            _candidatePayloadInventorySha256 =
                candidatePayloadInventorySha256.ToUpperInvariant();
            _paths = DuskFlowFenceProgramDataPaths.CreateDefault();
            new WindowsServiceStateDirectorySecurity().Validate(_paths);
            CaptureRunId = Guid.NewGuid();
            Deadline = DateTimeOffset.UtcNow + duration;
        }

        internal Guid CaptureRunId { get; }

        internal DateTimeOffset Deadline { get; }

        internal bool Passed { get; private set; }

        internal async Task BeginAsync()
        {
            if (_begun)
            {
                throw new InvalidOperationException("formal evidence window 已开始。 ");
            }

            var envelope = await WriteCommandAsync(
                FormalEvidenceCommandKind.Begin,
                "capture").ConfigureAwait(false);
            _ = await WaitForCommandAsync(envelope).ConfigureAwait(false);
            _begun = true;
        }

        internal async Task ProbeWhenStateAsync(
            string phase,
            ProtectionState[] expectedStates,
            OutageId? expectedOutageId = null,
            bool requireNewGeneration = false,
            bool requireNewService = false)
        {
            if (!_begun || _completed || expectedStates.Length == 0)
            {
                throw new InvalidOperationException("formal Probe 的会话状态无效。 ");
            }

            var policyEvent = await WaitForPolicyAsync(
                    expectedStates,
                    expectedOutageId,
                    requireNewGeneration ? _lastPolicyGeneration : 0,
                    requireNewService ? _lastPolicyServiceProcessId : 0)
                .ConfigureAwait(false);
            if (policyEvent.Policy is null)
            {
                throw new InvalidOperationException("formal policy receipt 缺失。 ");
            }
            _lastPolicyEventSequence = policyEvent.Sequence;
            _lastPolicyGeneration = policyEvent.Policy.Generation;
            _lastPolicyServiceProcessId = policyEvent.ServiceProcessId;
            var envelope = await WriteCommandAsync(
                FormalEvidenceCommandKind.Probe,
                phase).ConfigureAwait(false);
            _ = await WaitForCommandAsync(envelope).ConfigureAwait(false);
            var probeEvent = await WaitForProbeEvidenceAsync(envelope)
                .ConfigureAwait(false);
            _lastPolicyEventSequence = Math.Max(
                _lastPolicyEventSequence,
                probeEvent.Sequence);
            _acceptedProbeCount++;
        }

        internal async Task<FormalAcceptedIpcCommandEvidence>
            WaitForAcceptedIpcCommandAsync(
                ClientCommandKind kind,
                bool requireRiskConfirmation,
                OutageId? expectedOutageId = null)
        {
            while (DateTimeOffset.UtcNow < Deadline)
            {
                var ledger = await TryReadLedgerAsync().ConfigureAwait(false);
                var match = ledger?.Events
                    .Where(item => item.CaptureRunId == CaptureRunId
                        && item.Sequence > _lastAcceptedIpcEventSequence
                        && item.Kind == FormalEvidenceEventKind.IpcCommandAccepted
                        && item.AcceptedIpcCommand is { } command
                        && command.Kind == kind
                        && command.ResultCode == CommandResultCode.Accepted
                        && command.ClientLeaseId != Guid.Empty
                        && command.ClientProcessId > 0
                        && command.ClientWindowsSessionId >= 0
                        && command.RiskConfirmed == requireRiskConfirmation
                        && (expectedOutageId is null
                            || command.OutageId == expectedOutageId))
                    .OrderBy(static item => item.Sequence)
                    .FirstOrDefault();
                if (match?.AcceptedIpcCommand is { } accepted)
                {
                    _lastAcceptedIpcEventSequence = match.Sequence;
                    _lastPolicyEventSequence = Math.Max(
                        _lastPolicyEventSequence,
                        match.Sequence);
                    return accepted;
                }

                await Task.Delay(TimeSpan.FromMilliseconds(100)).ConfigureAwait(false);
            }

            throw new InvalidOperationException(
                $"未在 capture window 内观察到真实 App accepted IPC receipt：{kind}");
        }

        internal async Task<OutageId> WaitForBlockedTransitionAsync()
        {
            var blocked = await WaitForPolicyAsync(
                    [ProtectionState.MobileLostBlocked],
                    expectedOutageId: null,
                    minimumGenerationExclusive: _lastPolicyGeneration,
                    previousServiceProcessId: 0)
                .ConfigureAwait(false);
            if (blocked.Policy?.ActiveOutageId is not OutageId outageId)
            {
                throw new InvalidOperationException(
                    "MobileLostBlocked transition 未携带 active outage identity。 ");
            }

            _lastPolicyEventSequence = blocked.Sequence;
            _lastPolicyGeneration = blocked.Policy.Generation;
            _lastPolicyServiceProcessId = blocked.ServiceProcessId;
            return outageId;
        }

        internal async Task<FormalAcceptedIpcCommandEvidence>
            WaitForCampusAuthorizationAsync(OutageId expectedOutageId)
        {
            var challenge = await WaitForAcceptedIpcCommandAsync(
                ClientCommandKind.RequestCampusOverrideRiskChallenge,
                requireRiskConfirmation: false,
                expectedOutageId).ConfigureAwait(false);
            if (challenge.OutageId is null
                || challenge.RiskChallengeId is not Guid challengeId
                || challengeId == Guid.Empty)
            {
                throw new InvalidOperationException(
                    "风险 challenge receipt 未绑定 outage/challenge identity。 ");
            }

            var authorization = await WaitForAcceptedIpcCommandAsync(
                ClientCommandKind.AuthorizeCampusForCurrentOutage,
                requireRiskConfirmation: true,
                challenge.OutageId).ConfigureAwait(false);
            if (authorization.RiskChallengeId != challengeId
                || authorization.ClientLeaseId != challenge.ClientLeaseId
                || authorization.ClientProcessId != challenge.ClientProcessId)
            {
                throw new InvalidOperationException(
                    "Authorize receipt 未绑定同一 challenge、lease 与 App process。 ");
            }
            return authorization;
        }

        internal async Task WaitForRecoveryAsync(FormalRecoveryTriggerKind trigger)
        {
            while (DateTimeOffset.UtcNow < Deadline)
            {
                var ledger = await TryReadLedgerAsync().ConfigureAwait(false);
                var match = ledger?.Events
                    .Where(item => item.CaptureRunId == CaptureRunId
                        && item.Kind == FormalEvidenceEventKind.RecoveryCompleted
                        && item.Recovery?.Trigger == trigger
                        && item.Recovery.Completed)
                    .OrderBy(static item => item.Sequence)
                    .LastOrDefault();
                if (match is not null)
                {
                    return;
                }

                await Task.Delay(TimeSpan.FromMilliseconds(150)).ConfigureAwait(false);
            }

            throw new InvalidOperationException(
                $"未在 capture 窗口内观察到 Service recovery receipt：{trigger}");
        }

        internal async Task CompleteAsync()
        {
            if (!_begun || _completed)
            {
                return;
            }

            var envelope = await WriteCommandAsync(
                FormalEvidenceCommandKind.End,
                "capture").ConfigureAwait(false);
            _ = await WaitForCommandAsync(envelope).ConfigureAwait(false);
            _completed = true;
            Passed = _acceptedProbeCount > 0;
        }

        internal async Task ExportAsync(string destinationPath)
        {
            if (!_completed || !Passed)
            {
                throw new InvalidOperationException(
                    "formal evidence window 未完整结束或没有受保护 Probe receipt。 ");
            }

            var ledger = await ReadLedgerAsync().ConfigureAwait(false);
            var events = ledger.Events
                .Where(item => item.CaptureRunId == CaptureRunId)
                .OrderBy(static item => item.Sequence)
                .ToImmutableArray();
            var cursors = ledger.CommandCursors
                .Where(item => item.CaptureRunId == CaptureRunId)
                .ToImmutableArray();
            var accepted = events.Where(static item => item.Command is not null).ToArray();
            if (cursors.Length != 1
                || !cursors[0].CaptureStarted
                || !cursors[0].CaptureStopped
                || accepted.Count(item =>
                    item.Command?.Command == FormalEvidenceCommandKind.Begin) != 1
                || accepted.Count(item =>
                    item.Command?.Command == FormalEvidenceCommandKind.End) != 1
                || accepted.Count(item =>
                    item.Command?.Command == FormalEvidenceCommandKind.Probe)
                    != _acceptedProbeCount
                || events.Count(static item =>
                    item.Kind == FormalEvidenceEventKind.LeakSelfTest
                    && item.LeakSelfTest is not null) != _acceptedProbeCount)
            {
                throw new InvalidOperationException(
                    "Service evidence 的 command/probe/boundary 数量不满足 exact-one contract。 ");
            }

            var exported = new FormalEvidenceDocument
            {
                Revision = ledger.Revision,
                UpdatedAt = ledger.UpdatedAt,
                Events = events,
                CommandCursors = cursors,
            };
            await File.WriteAllBytesAsync(
                destinationPath,
                JsonSerializer.SerializeToUtf8Bytes(exported, FormalJsonOptions))
                .ConfigureAwait(false);
        }

        internal void DeleteMailbox()
        {
            try
            {
                var envelope = ReadCurrentMailbox();
                if (envelope?.Request.CaptureRunId == CaptureRunId)
                {
                    File.Delete(_paths.FormalEvidenceRequestPath);
                }
            }
            catch (Exception exception) when (exception is
                IOException or UnauthorizedAccessException or JsonException)
            {
                // The expired protected mailbox cannot widen policy. Promotion
                // will fail if cleanup or the corresponding End receipt is absent.
            }
        }

        private async Task<FormalEvidenceRequestEnvelope> WriteCommandAsync(
            FormalEvidenceCommandKind command,
            string phase)
        {
            var now = DateTimeOffset.UtcNow;
            if (now >= Deadline)
            {
                throw new InvalidOperationException(
                    "formal evidence capture deadline 已到，拒绝写入新命令。 ");
            }

            var request = new FormalEvidenceCaptureRequest
            {
                CaptureRunId = CaptureRunId,
                Scenario = _options.ScenarioLabel,
                CandidatePayloadInventorySha256 =
                    _candidatePayloadInventorySha256,
                CommandSequence = checked(++_commandSequence),
                Command = command,
                Phase = phase,
                CreatedAt = now,
                ExpiresAt = now.AddMinutes(2),
                ProxyTargets = NormalizeAddresses(_options.ProxyTargets)
                    .ToImmutableArray(),
                DohTargets = NormalizeAddresses(_options.DohTargets)
                    .ToImmutableArray(),
                Ipv6Targets = NormalizeAddresses(_options.Ipv6Targets)
                    .ToImmutableArray(),
                DirectTargets = NormalizeAddresses(_options.DirectTargets)
                    .ToImmutableArray(),
                CampusDnsTargets = NormalizeAddresses(_options.AllowedCampusDns)
                    .ToImmutableArray(),
                CampusInternalQueryName =
                    $"dff-{CaptureRunId:N}.{_options.CampusDnsSuffix!.Trim().Trim('.')} ".Trim(),
                ExternalQueryName = $"dff-{CaptureRunId:N}.www.google.com",
                CampusBeaconUri = _options.CampusBeaconUri,
            };
            var bytes = JsonSerializer.SerializeToUtf8Bytes(request, FormalJsonOptions);
            if (bytes.Length > FormalEvidenceProtocol.MaximumRequestBytes)
            {
                throw new InvalidOperationException("formal evidence request 超过协议上限。 ");
            }

            Directory.CreateDirectory(_paths.StateDirectory);
            var temporary = Path.Combine(
                _paths.StateDirectory,
                $"formal-evidence-request.{Guid.NewGuid():N}.tmp");
            try
            {
                await using (var stream = new FileStream(
                    temporary,
                    FileMode.CreateNew,
                    FileAccess.Write,
                    FileShare.None,
                    16 * 1024,
                    FileOptions.Asynchronous | FileOptions.WriteThrough))
                {
                    await stream.WriteAsync(bytes).ConfigureAwait(false);
                    await stream.FlushAsync().ConfigureAwait(false);
                    stream.Flush(flushToDisk: true);
                }
                _fileSecurity.Protect(temporary);
                File.Move(temporary, _paths.FormalEvidenceRequestPath, overwrite: true);
                _fileSecurity.Protect(_paths.FormalEvidenceRequestPath);
                _fileSecurity.Validate(_paths.FormalEvidenceRequestPath);
            }
            finally
            {
                if (File.Exists(temporary))
                {
                    File.Delete(temporary);
                }
            }

            return new FormalEvidenceRequestEnvelope(
                request,
                Convert.ToHexString(SHA256.HashData(bytes)));
        }

        private async Task<FormalEvidenceEvent> WaitForCommandAsync(
            FormalEvidenceRequestEnvelope envelope)
        {
            while (DateTimeOffset.UtcNow < Deadline)
            {
                var ledger = await TryReadLedgerAsync().ConfigureAwait(false);
                var match = ledger?.Events.FirstOrDefault(item =>
                    item.CaptureRunId == CaptureRunId
                    && item.Command is { } receipt
                    && receipt.CommandSequence == envelope.Request.CommandSequence
                    && receipt.Command == envelope.Request.Command
                    && string.Equals(
                        receipt.RequestSha256,
                        envelope.RequestSha256,
                        StringComparison.OrdinalIgnoreCase)
                    && string.Equals(receipt.Phase, envelope.Request.Phase, StringComparison.Ordinal));
                if (match is not null)
                {
                    return match;
                }

                await Task.Delay(TimeSpan.FromMilliseconds(100)).ConfigureAwait(false);
            }

            throw new InvalidOperationException(
                $"Service 未接受 formal command seq={envelope.Request.CommandSequence} {envelope.Request.Command}。 ");
        }

        private async Task<FormalEvidenceEvent> WaitForPolicyAsync(
            ProtectionState[] expectedStates,
            OutageId? expectedOutageId,
            long minimumGenerationExclusive,
            int previousServiceProcessId)
        {
            while (DateTimeOffset.UtcNow < Deadline)
            {
                var ledger = await TryReadLedgerAsync().ConfigureAwait(false);
                var match = ledger?.Events
                    .Where(item => item.CaptureRunId == CaptureRunId
                        && item.Sequence > _lastPolicyEventSequence
                        && item.Kind == FormalEvidenceEventKind.PolicySnapshot
                        && item.Policy is not null
                        && expectedStates.Contains(item.Policy.State)
                        && item.Policy.Generation > minimumGenerationExclusive
                        && (expectedOutageId is null
                            || item.Policy.ActiveOutageId == expectedOutageId
                            || item.Policy.CampusOverrideOutageId == expectedOutageId)
                        && (previousServiceProcessId == 0
                            || item.ServiceProcessId != previousServiceProcessId))
                    .OrderBy(static item => item.Sequence)
                    .FirstOrDefault();
                if (match is not null)
                {
                    return match;
                }

                await Task.Delay(TimeSpan.FromMilliseconds(100)).ConfigureAwait(false);
            }

            throw new InvalidOperationException(
                "Service 未在 capture window 内发布期望的保护状态。 ");
        }

        private async Task<FormalEvidenceEvent> WaitForProbeEvidenceAsync(
            FormalEvidenceRequestEnvelope envelope)
        {
            while (DateTimeOffset.UtcNow < Deadline)
            {
                var ledger = await TryReadLedgerAsync().ConfigureAwait(false);
                var matches = ledger?.Events
                    .Where(item => item.CaptureRunId == CaptureRunId
                        && item.Kind == FormalEvidenceEventKind.LeakSelfTest
                        && item.LeakSelfTest is { } evidence
                        && evidence.Command.CommandSequence
                            == envelope.Request.CommandSequence
                        && string.Equals(
                            evidence.RequestSha256,
                            envelope.RequestSha256,
                            StringComparison.OrdinalIgnoreCase))
                    .ToArray();
                if (matches is { Length: 1 }
                    && matches[0].LeakSelfTest is { } selfTest
                    && !selfTest.Probes.IsDefaultOrEmpty
                    && selfTest.Probes.All(static probe =>
                        probe.Outcome != FormalProbeOutcome.Failed))
                {
                    return matches[0];
                }
                if (matches is { Length: > 1 })
                {
                    throw new InvalidOperationException(
                        "同一 formal Probe command 生成了重复 Service self-test receipt。 ");
                }

                await Task.Delay(TimeSpan.FromMilliseconds(100)).ConfigureAwait(false);
            }

            throw new InvalidOperationException(
                $"Service 未为 formal Probe seq={envelope.Request.CommandSequence} 生成完整 receipt。 ");
        }

        private async Task<FormalEvidenceDocument?> TryReadLedgerAsync()
        {
            try
            {
                return await ReadLedgerAsync().ConfigureAwait(false);
            }
            catch (Exception exception) when (exception is
                FileNotFoundException or
                DirectoryNotFoundException or
                IOException or
                UnauthorizedAccessException or
                JsonException or
                DnsCheckpointStoreException)
            {
                return null;
            }
        }

        private async Task<FormalEvidenceDocument> ReadLedgerAsync()
        {
            using var document = await ReadStrictJsonAsync(
                _paths.FormalEvidencePath,
                FormalEvidenceProtocol.MaximumDocumentBytes).ConfigureAwait(false);
            return JsonSerializer.Deserialize<FormalEvidenceDocument>(
                    document.RootElement.GetRawText(),
                    FormalJsonOptions)
                ?? throw new InvalidOperationException("Service formal evidence ledger 为空。 ");
        }

        private FormalEvidenceRequestEnvelope? ReadCurrentMailbox()
        {
            if (!File.Exists(_paths.FormalEvidenceRequestPath))
            {
                return null;
            }
            _fileSecurity.Validate(_paths.FormalEvidenceRequestPath);
            var bytes = File.ReadAllBytes(_paths.FormalEvidenceRequestPath);
            var request = JsonSerializer.Deserialize<FormalEvidenceCaptureRequest>(
                bytes,
                FormalJsonOptions);
            return request is null
                ? null
                : new FormalEvidenceRequestEnvelope(
                    request,
                    Convert.ToHexString(SHA256.HashData(bytes)));
        }
    }

    private static bool IsRelevantUnicastAddress(IPAddress address)
    {
        if (IPAddress.IsLoopback(address)
            || address.Equals(IPAddress.Any)
            || address.Equals(IPAddress.IPv6Any))
        {
            return false;
        }
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            return !address.IsIPv6LinkLocal && !address.IsIPv6Multicast;
        }
        if (address.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }
        var bytes = address.GetAddressBytes();
        return bytes.Length == 4 && !(bytes[0] == 169 && bytes[1] == 254);
    }

    private static void StartTrigger(
        string executablePath,
        IEnumerable<string> arguments)
    {
        if (!File.Exists(executablePath)
            || (File.GetAttributes(executablePath) & FileAttributes.ReparsePoint) != 0)
        {
            throw new InvalidOperationException("测试触发器不存在或是重解析点。");
        }

        var startInfo = new ProcessStartInfo
        {
            FileName = executablePath,
            UseShellExecute = false,
        };
        foreach (var argument in arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }

        _ = Process.Start(startInfo)
            ?? throw new InvalidOperationException("无法启动测试触发器。");
    }

    private static void EnsureAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent(TokenAccessLevels.Query);
        var principal = new WindowsPrincipal(identity);
        if (!principal.IsInRole(WindowsBuiltInRole.Administrator))
        {
            throw new InvalidOperationException(
                "PktMon 抓包需要从管理员终端运行；工具不会自动提权。只有 analyze 可在普通权限运行。");
        }
    }

    private static async ValueTask<object> DescribeFileAsync(string path)
    {
        await using var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            64 * 1024,
            FileOptions.Asynchronous | FileOptions.SequentialScan);
        var hash = await SHA256.HashDataAsync(stream).ConfigureAwait(false);
        return new
        {
            name = Path.GetFileName(path),
            size = stream.Length,
            sha256 = Convert.ToHexString(hash),
        };
    }

    private static async ValueTask<ProvenanceBundle> CollectProvenanceAsync(
        LeakTestOptions options,
        string effectiveCorePath)
    {
        var manifestPath = RequireRegularFile(options.BuildManifestPath!, "构建清单");
        var payloadRoot = RequireDirectory(options.PayloadRoot!, "发布 payload");
        var v2rayNPath = RequireRegularFile(options.V2rayNExecutablePath!, "v2rayN 程序");
        var corePath = RequireRegularFile(effectiveCorePath, "实际运行的代理核心程序");

        using var manifestDocument = await ReadBuildManifestAsync(manifestPath).ConfigureAwait(false);
        var root = manifestDocument.RootElement;
        RequireManifestString(root, "product", "DuskFlowFence");
        var version = RequireManifestString(root, "version");
        var sourceCommit = RequireManifestString(root, "sourceCommit");
        if (sourceCommit.Length != 40 || sourceCommit.Any(static character => !Uri.IsHexDigit(character)))
        {
            throw new InvalidOperationException("构建清单中的 sourceCommit 不是 40 位 Git 提交哈希。");
        }

        RequireManifestString(root, "runtimeIdentifier", "win-x64");
        RequireManifestBoolean(root, "selfContained", expected: true);
        RequireManifestBoolean(root, "arm64", expected: false);

        var requiredPayloadFiles = new[]
        {
            @"App\DuskFlowFence.App.exe",
            @"Service\DuskFlowFence.Service.exe",
            @"CoreShim\DuskFlowFence.CoreShim.exe",
            @"DnsBroker\DuskFlowFence.DnsBroker.exe",
            @"DirectRelay\DuskFlowFence.DirectRelay.exe",
            @"Maintenance\DuskFlowFence.Maintenance.exe",
        };
        foreach (var relativePath in requiredPayloadFiles)
        {
            var filePath = RequireRegularFile(
                Path.Combine(payloadRoot, relativePath),
                $"发布组件 {relativePath}");
            EnsureDuskFlowFenceVersion(filePath, version, relativePath);
        }
        var (payload, payloadInventorySha256) =
            await DescribePayloadInventoryAsync(payloadRoot).ConfigureAwait(false);

        var operatingSystem = ReadOperatingSystemIdentity();
        var toolVersion = Assembly.GetExecutingAssembly()
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?
            .InformationalVersion
            ?? Assembly.GetExecutingAssembly().GetName().Version?.ToString()
            ?? "unknown";
        var evidenceToolPath = RequireRegularFile(
            Environment.ProcessPath
                ?? throw new InvalidOperationException("无法确定证据工具程序路径。"),
            "证据工具程序");
        var (_, evidenceToolInventorySha256) =
            await DescribePayloadInventoryAsync(AppContext.BaseDirectory).ConfigureAwait(false);
        var v2rayVersionIdentity = ReadV2rayNVersionIdentity(
            v2rayNPath,
            options.V2rayNVersion!);
        var coreVersionProbe = await ProbeCoreVersionAsync(
            corePath,
            options.CoreVersion!).ConfigureAwait(false);
        return new ProvenanceBundle(
            new
            {
                version,
                sourceCommit,
                buildKind = RequireManifestString(root, "buildKind"),
                publishable = RequireManifestBoolean(root, "publishable"),
                manifest = await DescribeExecutableAsync(
                    manifestPath,
                    Path.GetFileName(manifestPath)).ConfigureAwait(false),
                payload,
                payloadInventorySha256,
            },
            new
            {
                declaredVersion = options.V2rayNVersion,
                detectedFileVersion = v2rayVersionIdentity.FileVersion,
                detectedProductVersion = v2rayVersionIdentity.ProductVersion,
                file = await DescribeExecutableAsync(
                    v2rayNPath,
                    "v2rayN.exe").ConfigureAwait(false),
            },
            new
            {
                kind = options.CoreKind!.ToLowerInvariant(),
                declaredVersion = options.CoreVersion,
                versionProbe = coreVersionProbe,
                file = await DescribeExecutableAsync(
                    corePath,
                    string.Equals(options.CoreKind, "xray", StringComparison.OrdinalIgnoreCase)
                        ? "xray.exe"
                        : "sing-box.exe").ConfigureAwait(false),
            },
            operatingSystem,
            new
            {
                product = "DuskFlowFence.Tests.Leak",
                version = toolVersion,
                file = await DescribeExecutableAsync(
                    evidenceToolPath,
                    "DuskFlowFence.Tests.Leak.exe").ConfigureAwait(false),
                inventorySha256 = evidenceToolInventorySha256,
            });
    }

    private static V2rayNVersionIdentity ReadV2rayNVersionIdentity(
        string path,
        string declaredVersion)
    {
        var information = FileVersionInfo.GetVersionInfo(path);
        var fileVersion = information.FileVersion ?? string.Empty;
        var productVersion = information.ProductVersion ?? string.Empty;
        static bool Matches(string value, string expected) =>
            value.Equals(expected, StringComparison.Ordinal)
            || value.StartsWith(expected + ".", StringComparison.Ordinal)
            || value.StartsWith(expected + "+", StringComparison.Ordinal);
        if (!Matches(fileVersion, declaredVersion)
            && !Matches(productVersion, declaredVersion))
        {
            throw new InvalidOperationException(
                $"v2rayN 的 FileVersion/ProductVersion 未自动证明 {declaredVersion}。");
        }
        if (string.IsNullOrWhiteSpace(fileVersion))
        {
            fileVersion = productVersion;
        }
        if (string.IsNullOrWhiteSpace(productVersion))
        {
            productVersion = fileVersion;
        }
        return new V2rayNVersionIdentity(fileVersion, productVersion);
    }

    private static async ValueTask<object> ProbeCoreVersionAsync(
        string path,
        string declaredVersion)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = path,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        startInfo.ArgumentList.Add("version");
        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException("无法启动代理核心 version 探针。");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var outputTask = process.StandardOutput.ReadToEndAsync(timeout.Token);
        var errorTask = process.StandardError.ReadToEndAsync(timeout.Token);
        await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
        var output = (await outputTask.ConfigureAwait(false))
            + (await errorTask.ConfigureAwait(false));
        if (process.ExitCode != 0
            || string.IsNullOrWhiteSpace(output)
            || output.Length > 16 * 1024
            || !output.Contains(declaredVersion, StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                "代理核心 version 探针未自动证明声明版本。");
        }
        var normalized = output.Replace("\r\n", "\n", StringComparison.Ordinal).Trim();
        return new
        {
            argument = "version",
            exitCode = process.ExitCode,
            output = normalized,
            outputSha256 = Convert.ToHexString(
                SHA256.HashData(Encoding.UTF8.GetBytes(normalized))),
        };
    }

    private static string[] NormalizeAddresses(IEnumerable<IPAddress> addresses) =>
        addresses.Select(static address => address.ToString())
            .Order(StringComparer.Ordinal)
            .ToArray();

    private static bool IsRestoreLifecycleScenario(string scenario) =>
        string.Equals(scenario, "app-explicit-exit-restores", StringComparison.Ordinal)
        || string.Equals(scenario, "app-crash-restores", StringComparison.Ordinal);

    private static async ValueTask<bool> CaptureVerifyIdleLifecycleAsync(
        string payloadRoot,
        string reportPath)
    {
        var maintenancePath = RequireRegularFile(
            Path.Combine(
                payloadRoot,
                "Maintenance",
                "DuskFlowFence.Maintenance.exe"),
            "候选 Maintenance 程序");
        var startInfo = new ProcessStartInfo
        {
            FileName = maintenancePath,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        startInfo.ArgumentList.Add("verify-idle");
        startInfo.ArgumentList.Add("--json");
        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException("无法启动候选 Maintenance 生命周期检查。");
        var outputTask = process.StandardOutput.ReadToEndAsync();
        var errorTask = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync().ConfigureAwait(false);
        var output = await outputTask.ConfigureAwait(false);
        var error = await errorTask.ConfigureAwait(false);
        if (process.ExitCode != 0)
        {
            throw new InvalidOperationException(
                $"Maintenance verify-idle 失败（{process.ExitCode}）：{error}");
        }
        using var document = JsonDocument.Parse(
            output,
            new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 32,
            });
        var root = document.RootElement;
        var clean = root.TryGetProperty("operation", out var operation)
            && string.Equals(operation.GetString(), "verify-idle", StringComparison.Ordinal)
            && root.TryGetProperty("isClean", out var isClean)
            && isClean.ValueKind == JsonValueKind.True
            && root.TryGetProperty("dnsCheckpointPresent", out var dns)
            && dns.ValueKind == JsonValueKind.False
            && root.TryGetProperty("recoveryJournalPresent", out var journal)
            && journal.ValueKind == JsonValueKind.False
            && root.TryGetProperty("service", out var service)
            && service.ValueKind == JsonValueKind.Object
            && service.TryGetProperty("state", out var serviceState)
            && string.Equals(serviceState.GetString(), "running", StringComparison.Ordinal);
        if (!clean)
        {
            throw new InvalidOperationException(
                "Maintenance verify-idle 未证明服务仍运行且 DNS、journal 与受管网络状态已回到空闲基线。");
        }
        await File.WriteAllTextAsync(reportPath, output, Encoding.UTF8).ConfigureAwait(false);
        return true;
    }

    private static async ValueTask<(IReadOnlyList<PayloadInventoryEntry> Files, string Digest)>
        DescribePayloadInventoryAsync(string payloadRoot)
    {
        foreach (var directory in Directory.EnumerateDirectories(
                     payloadRoot,
                     "*",
                     SearchOption.AllDirectories))
        {
            var info = new DirectoryInfo(directory);
            if ((info.Attributes & FileAttributes.ReparsePoint) != 0
                || info.LinkTarget is not null)
            {
                throw new InvalidOperationException($"发布 payload 含目录链接：{directory}");
            }
        }

        var paths = Directory.EnumerateFiles(payloadRoot, "*", SearchOption.AllDirectories)
            .Select(path => new
            {
                FullPath = path,
                RelativePath = Path.GetRelativePath(payloadRoot, path).Replace('\\', '/'),
            })
            .OrderBy(item => item.RelativePath, StringComparer.Ordinal)
            .ToArray();
        if (paths.Length == 0)
        {
            throw new InvalidOperationException("发布 payload 不能为空。");
        }

        var records = new List<PayloadInventoryEntry>(paths.Length);
        foreach (var item in paths)
        {
            if (item.RelativePath.Length == 0
                || Path.IsPathRooted(item.RelativePath)
                || item.RelativePath.Split('/').Contains("..", StringComparer.Ordinal)
                || item.RelativePath.Contains(':', StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"发布 payload 相对路径不安全：{item.RelativePath}");
            }

            var file = new FileInfo(item.FullPath);
            if ((file.Attributes & FileAttributes.ReparsePoint) != 0
                || file.LinkTarget is not null)
            {
                throw new InvalidOperationException($"发布 payload 含文件链接：{item.FullPath}");
            }
            EnsureSingleHardLink(item.FullPath);
            await using var stream = new FileStream(
                item.FullPath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read,
                64 * 1024,
                FileOptions.Asynchronous | FileOptions.SequentialScan);
            var hash = await SHA256.HashDataAsync(stream).ConfigureAwait(false);
            records.Add(new PayloadInventoryEntry(
                item.RelativePath,
                stream.Length,
                Convert.ToHexString(hash)));
        }

        var canonical = new StringBuilder();
        foreach (var record in records)
        {
            canonical.Append(record.Path)
                .Append('\t')
                .Append(record.Size.ToString(CultureInfo.InvariantCulture))
                .Append('\t')
                .Append(record.Sha256)
                .Append('\n');
        }
        var digest = Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(canonical.ToString())));
        return (records, digest);
    }

    private static void EnsureSingleHardLink(string path)
    {
        using var handle = File.OpenHandle(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            FileOptions.None);
        if (!GetFileInformationByHandle(handle, out var information))
        {
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastPInvokeError());
        }
        if (information.NumberOfLinks != 1)
        {
            throw new InvalidOperationException($"发布 payload 文件必须只有一个硬链接：{path}");
        }
    }

    private sealed record PayloadInventoryEntry(string Path, long Size, string Sha256);

    private sealed record ProvenanceBundle(
        object DuskFlowFence,
        object V2rayN,
        object Core,
        object OperatingSystem,
        object EvidenceTool);

    private sealed record V2rayNVersionIdentity(
        string FileVersion,
        string ProductVersion);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetFileInformationByHandle(
        SafeFileHandle file,
        out ByHandleFileInformation information);

    [StructLayout(LayoutKind.Sequential)]
    private struct ByHandleFileInformation
    {
        internal uint FileAttributes;
        private FileTime _creationTime;
        private FileTime _lastAccessTime;
        private FileTime _lastWriteTime;
        private uint _volumeSerialNumber;
        private uint _fileSizeHigh;
        private uint _fileSizeLow;
        internal uint NumberOfLinks;
        private uint _fileIndexHigh;
        private uint _fileIndexLow;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileTime
    {
        private uint _lowDateTime;
        private uint _highDateTime;
    }

    private static async ValueTask<JsonDocument> ReadBuildManifestAsync(string path)
    {
        var info = new FileInfo(path);
        if (info.Length is <= 0 or > 1024 * 1024)
        {
            throw new InvalidOperationException("构建清单为空或超过 1 MiB。");
        }

        await using var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            16 * 1024,
            FileOptions.Asynchronous | FileOptions.SequentialScan);
        try
        {
            return await JsonDocument.ParseAsync(
                stream,
                new JsonDocumentOptions
                {
                    AllowTrailingCommas = false,
                    CommentHandling = JsonCommentHandling.Disallow,
                    MaxDepth = 16,
                }).ConfigureAwait(false);
        }
        catch (JsonException exception)
        {
            throw new InvalidOperationException("构建清单不是有效的严格 JSON。", exception);
        }
    }

    private static string RequireManifestString(
        JsonElement root,
        string propertyName,
        string? expected = null)
    {
        if (!root.TryGetProperty(propertyName, out var property)
            || property.ValueKind != JsonValueKind.String
            || string.IsNullOrWhiteSpace(property.GetString()))
        {
            throw new InvalidOperationException($"构建清单缺少有效的 {propertyName}。");
        }

        var value = property.GetString()!;
        if (expected is not null && !string.Equals(value, expected, StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                $"构建清单的 {propertyName} 必须是 {expected}，实际为 {value}。");
        }

        return value;
    }

    private static bool RequireManifestBoolean(
        JsonElement root,
        string propertyName,
        bool? expected = null)
    {
        if (!root.TryGetProperty(propertyName, out var property)
            || property.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            throw new InvalidOperationException($"构建清单缺少有效的布尔字段 {propertyName}。");
        }

        var value = property.GetBoolean();
        if (expected.HasValue && value != expected.Value)
        {
            throw new InvalidOperationException(
                $"构建清单的 {propertyName} 必须是 {expected.Value.ToString().ToLowerInvariant()}。");
        }

        return value;
    }

    private static string RequireRegularFile(string path, string description)
    {
        var fullPath = Path.GetFullPath(path);
        if (!File.Exists(fullPath)
            || (File.GetAttributes(fullPath) & FileAttributes.ReparsePoint) != 0)
        {
            throw new InvalidOperationException($"{description}不存在或是重解析点：{fullPath}");
        }

        return fullPath;
    }

    private static string RequireDirectory(string path, string description)
    {
        var fullPath = Path.GetFullPath(path);
        if (!Directory.Exists(fullPath)
            || (File.GetAttributes(fullPath) & FileAttributes.ReparsePoint) != 0)
        {
            throw new InvalidOperationException($"{description}目录不存在或是重解析点：{fullPath}");
        }

        return fullPath;
    }

    private static async ValueTask<object> DescribeExecutableAsync(
        string path,
        string displayPath)
    {
        var info = new FileInfo(path);
        await using var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            64 * 1024,
            FileOptions.Asynchronous | FileOptions.SequentialScan);
        var hash = await SHA256.HashDataAsync(stream).ConfigureAwait(false);
        return new
        {
            path = displayPath,
            size = info.Length,
            sha256 = Convert.ToHexString(hash),
        };
    }

    private static void EnsureDuskFlowFenceVersion(
        string path,
        string manifestVersion,
        string relativePath)
    {
        if (!Version.TryParse(manifestVersion, out var expected)
            || !Version.TryParse(FileVersionInfo.GetVersionInfo(path).FileVersion, out var actual)
            || actual.Major != expected.Major
            || actual.Minor != expected.Minor
            || actual.Build != expected.Build)
        {
            throw new InvalidOperationException(
                $"发布组件 {relativePath} 的文件版本与构建清单 {manifestVersion} 不一致。");
        }
    }

    private static object ReadOperatingSystemIdentity()
    {
        using var key = Registry.LocalMachine.OpenSubKey(
            @"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            writable: false);
        return new
        {
            description = System.Runtime.InteropServices.RuntimeInformation.OSDescription,
            version = Environment.OSVersion.Version.ToString(),
            displayVersion = key?.GetValue("DisplayVersion") as string,
            currentBuild = key?.GetValue("CurrentBuildNumber") as string,
            updateBuildRevision = key?.GetValue("UBR") is int ubr ? ubr : (int?)null,
            architecture = System.Runtime.InteropServices.RuntimeInformation.OSArchitecture.ToString(),
        };
    }
}
