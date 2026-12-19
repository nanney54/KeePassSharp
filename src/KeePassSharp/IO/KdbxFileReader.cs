using System.Buffers.Binary;
using System.Text;

namespace KeePassSharp.IO;

public sealed class KdbxFileReader : IDisposable {
    public KdbxFileReader(Stream stream, bool leaveOpen) {
        this.reader = new(stream, Encoding.UTF8, leaveOpen);
    }

    public KdbxFileReader(string kdbxFilePath)
        : this(File.OpenRead(kdbxFilePath), leaveOpen: false) { }

    public void Dispose() {
        this.reader.Dispose();
    }

    public KdbxFile Read() => new() {
        Header = this.ReadHeader(),
    };

    private KdbxHeader ReadHeader() {
        uint signature1 = this.reader.ReadUInt32();
        uint signature2 = this.reader.ReadUInt32();
        uint formatVersion = this.reader.ReadUInt32();

        HeaderFields fields = this.ReadFields();

        return new KdbxHeader() {
            Signature1 = signature1,
            Signature2 = signature2,
            FormatVersion = formatVersion,
            CompressionAlgorithm = fields.CompressionAlgorithm,
            EncryptionAlgorithm = fields.EncryptionAlgorithm,
            EncryptionIV = fields.EncryptionIV,
            MasterSaltSeed = fields.MasterSaltSeed,
        };
    }

    private HeaderFields ReadFields() {
        Dictionary<FieldId, byte[]> fields = [];

        while (((FieldId)this.reader.ReadByte()) is FieldId id and not FieldId.EndOfHeader) {
            int size = this.reader.ReadInt32();
            byte[] value = this.reader.ReadBytes(size);

            fields.Add(id, value);
        }

        return HeaderFields.Parse(fields);
    }

    private sealed class HeaderFields {
        private HeaderFields() { }

        public static HeaderFields Parse(IReadOnlyDictionary<FieldId, byte[]> fields) {
            (EncryptionAlgorithm encryptionAlgorithm, int expectedIVLength)
                = fields[FieldId.EncryptionAlgorithm].AsSpan() switch {
                    Span<byte> aes when aes.SequenceEqual(AesUuid)
                        => (EncryptionAlgorithm.AES256, 16),
                    Span<byte> chacha when chacha.SequenceEqual(ChaCha20Uuid)
                        => (EncryptionAlgorithm.ChaCha20, 12),
                    _ => throw new InvalidDataException("Unsupported encryption algorithm.")
                };

            byte[] encryptionIV = fields[FieldId.EncryptionIV];

            if (encryptionIV.Length != expectedIVLength) {
                throw new InvalidDataException(
                    "Invalid encryption IV length: " +
                    $"expected {expectedIVLength} bytes, got {encryptionIV.Length}.");
            }

            CompressionAlgorithm compressionAlgorithm = (CompressionAlgorithm)BinaryPrimitives
                .ReadUInt32LittleEndian(fields[FieldId.CompressionAlgorithm]);

            byte[] masterSaltSeed = fields[FieldId.MasterSaltSeed];

            if (masterSaltSeed.Length != 32) {
                throw new InvalidDataException(
                    "Invalid master salt seed length: " +
                    $"expected 32 bytes, got {masterSaltSeed.Length}.");
            }

            return new HeaderFields() {
                EncryptionAlgorithm = encryptionAlgorithm,
                CompressionAlgorithm = compressionAlgorithm,
                MasterSaltSeed = masterSaltSeed,
                EncryptionIV = encryptionIV,
            };
        }

        public EncryptionAlgorithm EncryptionAlgorithm { get; init; }
        public CompressionAlgorithm CompressionAlgorithm { get; init; }
        public required byte[] MasterSaltSeed { get; init; }
        public required byte[] EncryptionIV { get; init; }

        private static readonly byte[] AesUuid = [
            0x31, 0xC1, 0xF2, 0xE6, 0xBF, 0x71, 0x43, 0x50,
            0xBE, 0x58, 0x05, 0x21, 0x6A, 0xFC, 0x5A, 0xFF,
        ];

        private static readonly byte[] ChaCha20Uuid = [
            0xD6, 0x03, 0x8A, 0x2B, 0x8B, 0x6F, 0x4C, 0xB5,
            0xA5, 0x24, 0x33, 0x9A, 0x31, 0xDB, 0xB5, 0x9A,
        ];
    }

    private enum FieldId : byte {
        EndOfHeader = 0,
        EncryptionAlgorithm = 2,
        CompressionAlgorithm = 3,
        MasterSaltSeed = 4,
        EncryptionIV = 7,
        KDFParameters = 11,
        PublicCustomData = 12,
    }

    private readonly BinaryReader reader;
}
