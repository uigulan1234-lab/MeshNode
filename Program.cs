using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace MeshNode;

internal sealed record PeerInfo(string Id, string IpAddress, int TcpPort, DateTime LastSeenUtc);

internal sealed record WireEnvelope(
    string MessageId,
    string From,
    string To,
    int Ttl,
    long TimestampUnixMs,
    string NonceBase64,
    string TagBase64,
    string CipherTextBase64
);

internal sealed class CryptoBox
{
    private readonly byte[] _key32;

    public CryptoBox(string secretKey)
    {
        _key32 = SHA256.HashData(Encoding.UTF8.GetBytes(secretKey));
    }

    public (string NonceBase64, string TagBase64, string CipherTextBase64) Encrypt(string plainText)
    {
        var plainBytes = Encoding.UTF8.GetBytes(plainText);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var tag = new byte[16];
        var cipherBytes = new byte[plainBytes.Length];

        using var aes = new AesGcm(_key32, tagSizeInBytes: 16);
        aes.Encrypt(nonce, plainBytes, cipherBytes, tag);

        return (
            Convert.ToBase64String(nonce),
            Convert.ToBase64String(tag),
            Convert.ToBase64String(cipherBytes)
        );
    }

    public string? TryDecrypt(string nonceBase64, string tagBase64, string cipherTextBase64)
    {
        try
        {
            var nonce = Convert.FromBase64String(nonceBase64);
            var tag = Convert.FromBase64String(tagBase64);
            var cipherBytes = Convert.FromBase64String(cipherTextBase64);
            var plainBytes = new byte[cipherBytes.Length];

            using var aes = new AesGcm(_key32, tagSizeInBytes: 16);
            aes.Decrypt(nonce, cipherBytes, tag, plainBytes);

            return Encoding.UTF8.GetString(plainBytes);
        }
        catch (CryptographicException)
        {
            return null;
        }
        catch (FormatException)
        {
            return null;
        }
    }
}

internal sealed class MeshRouterNode
{
    private readonly string _nodeId;
    private readonly int _tcpPort;
    private readonly int _udpDiscoveryPort;
    private readonly int _peerTimeoutSeconds;
    private readonly int _beaconIntervalSeconds;
    private readonly int _defaultTtl;
    private readonly CryptoBox _crypto;

    private readonly object _peersLock = new();
    private readonly Dictionary<string, PeerInfo> _peers = new(StringComparer.OrdinalIgnoreCase);

    private readonly object _seenLock = new();
    private readonly Dictionary<string, DateTime> _seenMessages = new(StringComparer.Ordinal);
    private readonly TimeSpan _seenMessageTtl = TimeSpan.FromSeconds(60);

    private readonly JsonSerializerOptions _jsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    public MeshRouterNode(
        string nodeId,
        int tcpPort,
        int udpDiscoveryPort,
        string secretKey,
        int peerTimeoutSeconds = 15,
        int beaconIntervalSeconds = 4,
        int defaultTtl = 5)
    {
        _nodeId = nodeId;
        _tcpPort = tcpPort;
        _udpDiscoveryPort = udpDiscoveryPort;
        _peerTimeoutSeconds = peerTimeoutSeconds;
        _beaconIntervalSeconds = beaconIntervalSeconds;
        _defaultTtl = defaultTtl;
        _crypto = new CryptoBox(secretKey);
    }

    public async Task RunAsync(CancellationToken ct)
    {
        Log($"Узел '{_nodeId}' запущен. TCP-порт: {_tcpPort}, UDP-маячки: {_udpDiscoveryPort}, TTL соседа: {_peerTimeoutSeconds}с");

        var beaconTask = BroadcastBeaconsAsync(ct);
        var listenerTask = ListenUdpBeaconsAsync(ct);
        var cleanupTask = CleanupExpiredPeersAsync(ct);
        var tcpServerTask = RunTcpServerAsync(ct);
        var consoleTask = RunConsoleCommandsAsync(ct);

        await Task.WhenAny(beaconTask, listenerTask, cleanupTask, tcpServerTask, consoleTask);
    }

    private async Task BroadcastBeaconsAsync(CancellationToken ct)
    {
        using var udpClient = new UdpClient();
        udpClient.EnableBroadcast = true;

        var payload = Encoding.UTF8.GetBytes($"MESH_DISCOVERY|v1|{_nodeId}|{_tcpPort}");
        var broadcastEp = new IPEndPoint(IPAddress.Broadcast, _udpDiscoveryPort);
        var loopbackEp = new IPEndPoint(IPAddress.Loopback, _udpDiscoveryPort);

        while (!ct.IsCancellationRequested)
        {
            try
            {
                await udpClient.SendAsync(payload, payload.Length, broadcastEp);
                await udpClient.SendAsync(payload, payload.Length, loopbackEp);
            }
            catch (Exception ex)
            {
                Log($"Ошибка отправки UDP-маячка: {ex.Message}");
            }

            try
            {
                await Task.Delay(TimeSpan.FromSeconds(_beaconIntervalSeconds), ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private async Task ListenUdpBeaconsAsync(CancellationToken ct)
    {
        using var udpClient = new UdpClient();
        udpClient.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        udpClient.Client.Bind(new IPEndPoint(IPAddress.Any, _udpDiscoveryPort));

        while (!ct.IsCancellationRequested)
        {
            UdpReceiveResult received;
            try
            {
                received = await udpClient.ReceiveAsync(ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                Log($"Ошибка приёма UDP-маячка: {ex.Message}");
                continue;
            }

            var message = Encoding.UTF8.GetString(received.Buffer).Trim();
            var parts = message.Split('|');
            if (parts.Length != 4 || parts[0] != "MESH_DISCOVERY" || parts[1] != "v1")
                continue;

            var remoteId = parts[2];
            if (string.IsNullOrWhiteSpace(remoteId) || string.Equals(remoteId, _nodeId, StringComparison.OrdinalIgnoreCase))
                continue;

            if (!int.TryParse(parts[3], out var remoteTcpPort) || remoteTcpPort <= 0 || remoteTcpPort > 65535)
                continue;

            var ip = received.RemoteEndPoint.Address.ToString();
            if (received.RemoteEndPoint.Address.Equals(IPAddress.Loopback))
                ip = "127.0.0.1";

            UpsertPeer(remoteId, ip, remoteTcpPort);
        }
    }

    private void UpsertPeer(string peerId, string ip, int tcpPort)
    {
        bool isNew;
        lock (_peersLock)
        {
            isNew = !_peers.ContainsKey(peerId);
            _peers[peerId] = new PeerInfo(peerId, ip, tcpPort, DateTime.UtcNow);
        }

        if (isNew)
        {
            Log($"Обнаружен новый сосед: {peerId} ({ip}:{tcpPort})");
        }
    }

    private async Task CleanupExpiredPeersAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(2), ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            List<PeerInfo> expired;
            lock (_peersLock)
            {
                var cutoff = DateTime.UtcNow.AddSeconds(-_peerTimeoutSeconds);
                expired = _peers.Values.Where(p => p.LastSeenUtc < cutoff).ToList();
                foreach (var p in expired)
                {
                    _peers.Remove(p.Id);
                }
            }

            foreach (var p in expired)
            {
                Log($"Сосед удалён по таймауту (TTL {_peerTimeoutSeconds}с): {p.Id} ({p.IpAddress}:{p.TcpPort})");
            }
        }
    }

    private List<PeerInfo> GetPeersSnapshot()
    {
        lock (_peersLock)
        {
            return _peers.Values.OrderBy(p => p.Id, StringComparer.OrdinalIgnoreCase).ToList();
        }
    }

    private async Task RunTcpServerAsync(CancellationToken ct)
    {
        var listener = new TcpListener(IPAddress.Any, _tcpPort);
        listener.Start();

        try
        {
            while (!ct.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await listener.AcceptTcpClientAsync(ct);
                }
                catch (OperationCanceledException)
                {
                    break;
                }

                _ = Task.Run(() => HandleTcpClientAsync(client, ct), CancellationToken.None);
            }
        }
        finally
        {
            listener.Stop();
        }
    }

    private async Task HandleTcpClientAsync(TcpClient client, CancellationToken ct)
    {
        using var tcpClient = client;
        await using var stream = tcpClient.GetStream();

        try
        {
            var payloadBytes = await ReadFramedMessageAsync(stream, ct);
            if (payloadBytes is null || payloadBytes.Length == 0)
                return;

            var json = Encoding.UTF8.GetString(payloadBytes);
            var envelope = JsonSerializer.Deserialize<WireEnvelope>(json, _jsonOptions);
            if (envelope is null || string.IsNullOrWhiteSpace(envelope.MessageId))
                return;

            if (!MarkMessageSeenIfNew(envelope.MessageId))
                return;

            bool isForMe = string.Equals(envelope.To, _nodeId, StringComparison.OrdinalIgnoreCase);
            bool isBroadcast = string.Equals(envelope.To, "*", StringComparison.OrdinalIgnoreCase) ||
                               string.Equals(envelope.To, "broadcast", StringComparison.OrdinalIgnoreCase);

            if (isForMe || isBroadcast)
            {
                var decryptedText = _crypto.TryDecrypt(envelope.NonceBase64, envelope.TagBase64, envelope.CipherTextBase64);
                if (decryptedText is null)
                {
                    Log($"Получен пакет [id={envelope.MessageId}] от '{envelope.From}' для '{envelope.To}', но расшифровка не удалась (неверный ключ/целостность).");
                }
                else
                {
                    Log($"ПРИНЯТО [id={envelope.MessageId}] от '{envelope.From}' -> '{envelope.To}' (ttl={envelope.Ttl}): {decryptedText}");
                }
            }

            if (!isForMe && envelope.Ttl > 1)
            {
                var forwarded = envelope with { Ttl = envelope.Ttl - 1 };
                Log($"ПЕРЕСЫЛКА [id={forwarded.MessageId}] от '{forwarded.From}' -> '{forwarded.To}' (оставшийся ttl={forwarded.Ttl})");
                await ForwardToNeighborsAsync(forwarded, ct);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Log($"Ошибка обработки TCP-соединения: {ex.Message}");
        }
    }

    public async Task SendMessageAsync(string targetId, string plainText, CancellationToken ct)
    {
        var (nonceB64, tagB64, cipherB64) = _crypto.Encrypt(plainText);
        var envelope = new WireEnvelope(
            MessageId: Guid.NewGuid().ToString("N"),
            From: _nodeId,
            To: targetId,
            Ttl: _defaultTtl,
            TimestampUnixMs: DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
            NonceBase64: nonceB64,
            TagBase64: tagB64,
            CipherTextBase64: cipherB64
        );

        MarkMessageSeenIfNew(envelope.MessageId);

        var peers = GetPeersSnapshot();
        if (peers.Count == 0)
        {
            Log($"Нет известных соседей для отправки сообщения [id={envelope.MessageId}].");
            return;
        }

        var directPeer = peers.FirstOrDefault(p => string.Equals(p.Id, targetId, StringComparison.OrdinalIgnoreCase));
        if (directPeer is not null)
        {
            var ok = await TrySendEnvelopeToPeerAsync(directPeer, envelope, ct);
            Log(ok
                ? $"ОТПРАВЛЕНО напрямую [id={envelope.MessageId}] -> '{directPeer.Id}' ({directPeer.IpAddress}:{directPeer.TcpPort})"
                : $"Не удалось отправить напрямую '{directPeer.Id}', выполняем пересылку через соседей [id={envelope.MessageId}]");
            if (ok) return;
        }

        Log($"ОТПРАВЛЕНО через mesh [id={envelope.MessageId}] -> '{targetId}' (ttl={envelope.Ttl}, соседей={peers.Count})");
        await ForwardToNeighborsAsync(envelope, ct);
    }

    private async Task ForwardToNeighborsAsync(WireEnvelope envelope, CancellationToken ct)
    {
        var peers = GetPeersSnapshot();
        foreach (var peer in peers)
        {
            if (string.Equals(peer.Id, envelope.From, StringComparison.OrdinalIgnoreCase))
                continue;

            _ = await TrySendEnvelopeToPeerAsync(peer, envelope, ct);
        }
    }

    private async Task<bool> TrySendEnvelopeToPeerAsync(PeerInfo peer, WireEnvelope envelope, CancellationToken ct)
    {
        try
        {
            using var client = new TcpClient();
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(3));

            await client.ConnectAsync(peer.IpAddress, peer.TcpPort, timeoutCts.Token);
            await using var stream = client.GetStream();

            var jsonBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(envelope, _jsonOptions));
            var lengthPrefix = BitConverter.GetBytes(IPAddress.HostToNetworkOrder(jsonBytes.Length));

            await stream.WriteAsync(lengthPrefix, timeoutCts.Token);
            await stream.WriteAsync(jsonBytes, timeoutCts.Token);
            await stream.FlushAsync(timeoutCts.Token);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static async Task<byte[]?> ReadFramedMessageAsync(NetworkStream stream, CancellationToken ct)
    {
        var lenBuf = new byte[4];
        if (!await ReadExactAsync(stream, lenBuf, ct))
            return null;

        var length = IPAddress.NetworkToHostOrder(BitConverter.ToInt32(lenBuf, 0));
        if (length <= 0 || length > 1024 * 1024)
            return null;

        var payload = new byte[length];
        if (!await ReadExactAsync(stream, payload, ct))
            return null;

        return payload;
    }

    private static async Task<bool> ReadExactAsync(NetworkStream stream, byte[] buffer, CancellationToken ct)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), ct);
            if (read <= 0)
                return false;
            offset += read;
        }
        return true;
    }

    private bool MarkMessageSeenIfNew(string messageId)
    {
        lock (_seenLock)
        {
            var now = DateTime.UtcNow;
            var expiredKeys = _seenMessages
                .Where(kv => now - kv.Value > _seenMessageTtl)
                .Select(kv => kv.Key)
                .ToList();

            foreach (var key in expiredKeys)
                _seenMessages.Remove(key);

            if (_seenMessages.ContainsKey(messageId))
                return false;

            _seenMessages[messageId] = now;
            return true;
        }
    }

    private async Task RunConsoleCommandsAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            string? line;
            try
            {
                line = await Task.Run(Console.ReadLine, ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            if (line is null)
                break;

            var trimmed = line.Trim();
            if (string.IsNullOrEmpty(trimmed))
                continue;

            if (trimmed.Equals("/quit", StringComparison.OrdinalIgnoreCase))
            {
                Log("Завершение работы узла...");
                Environment.Exit(0);
            }
            else if (trimmed.Equals("/peers", StringComparison.OrdinalIgnoreCase))
            {
                var peers = GetPeersSnapshot();
                Log($"Известные соседи ({peers.Count}):");
                if (peers.Count == 0)
                {
                    Console.WriteLine("  (список пуст)");
                }
                else
                {
                    foreach (var p in peers)
                    {
                        var ageSec = (DateTime.UtcNow - p.LastSeenUtc).TotalSeconds;
                        Console.WriteLine($"  - ID: {p.Id} | IP: {p.IpAddress} | TCP: {p.TcpPort} | Обновлён: {ageSec:0.0}с назад");
                    }
                }
            }
            else if (trimmed.StartsWith("/send ", StringComparison.OrdinalIgnoreCase))
            {
                var rest = trimmed[6..].TrimStart();
                var spaceIdx = rest.IndexOf(' ');
                if (spaceIdx <= 0)
                {
                    Console.WriteLine("Использование: /send <id> <text>");
                    continue;
                }

                var targetId = rest[..spaceIdx].Trim();
                var text = rest[(spaceIdx + 1)..];
                await SendMessageAsync(targetId, text, ct);
            }
            else if (trimmed.StartsWith("/broadcast ", StringComparison.OrdinalIgnoreCase))
            {
                var text = trimmed[11..];
                if (string.IsNullOrWhiteSpace(text))
                {
                    Console.WriteLine("Использование: /broadcast <text>");
                    continue;
                }

                await SendMessageAsync("*", text, ct);
            }
            else
            {
                Console.WriteLine("Доступные команды: /peers, /send <id> <text>, /broadcast <text>, /quit");
            }
        }
    }

    private static void Log(string message)
    {
        Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] {message}");
    }
}

internal static class Program
{
    public static async Task Main(string[] args)
    {
        string nodeId = GetArg(args, "--id") ?? $"node-{Random.Shared.Next(100, 999)}";
        int tcpPort = int.TryParse(GetArg(args, "--tcp-port"), out var tp) ? tp : 5101;
        int udpPort = int.TryParse(GetArg(args, "--udp-port"), out var up) ? up : 50001;
        string secretKey = GetArg(args, "--key")
            ?? Environment.GetEnvironmentVariable("MESH_SECRET_KEY")
            ?? "default-mesh-secret-key-2026";
        int ttlSeconds = int.TryParse(GetArg(args, "--ttl-sec"), out var ttlS) ? ttlS : 15;

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };

        var node = new MeshRouterNode(
            nodeId: nodeId,
            tcpPort: tcpPort,
            udpDiscoveryPort: udpPort,
            secretKey: secretKey,
            peerTimeoutSeconds: ttlSeconds);

        await node.RunAsync(cts.Token);
    }

    private static string? GetArg(string[] args, string name)
    {
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], name, StringComparison.OrdinalIgnoreCase))
                return args[i + 1];
        }
        return null;
    }
}
