namespace KeePassSharp;

public sealed class KdbxHeader {
    public required uint Signature1 { get; init; }
    public required uint Signature2 { get; init; }
    public required uint FormatVersion { get; init; }
    public EncryptionAlgorithm EncryptionAlgorithm { get; init; }
    public CompressionAlgorithm CompressionAlgorithm { get; init; }
    public required byte[] MasterSaltSeed { get; init; }
    public required byte[] EncryptionIV { get; init; }
}
