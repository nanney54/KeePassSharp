using KeePassSharp;
using KeePassSharp.IO;

namespace KeePassSharpTest;

public sealed class HeaderReaderTests {
    [Test]
    public async Task The_sample_AES_GZip_database_has_the_expected_header_metadata() {
        //arrange
        using KdbxFileReader reader = new(GetKdbxPath("Database_AES_GZip"));

        //act
        KdbxFile result = reader.Read();

        //assert
        await Assert
            .That(result.Header)
            .IsEquivalentTo(new KdbxHeader() {
                Signature1 = 0x9AA2D903,
                Signature2 = 0xB54BFB67,
                FormatVersion = 0x00040000,
                EncryptionAlgorithm = EncryptionAlgorithm.AES256,
                CompressionAlgorithm = CompressionAlgorithm.GZip,
                EncryptionIV = [
                    0x92, 0x5A, 0xF3, 0x04,
                    0xE3, 0x87, 0xD6, 0xA1,
                    0xEB, 0xF3, 0x88, 0x8E,
                    0x80, 0x3F, 0x5D, 0xEC,
                ],
                MasterSaltSeed = [
                    0x95, 0x1B, 0x5B, 0x8B,
                    0x41, 0xD8, 0x42, 0x58,
                    0x50, 0x09, 0x51, 0xE7,
                    0x74, 0x01, 0xFD, 0x4E,
                    0x9F, 0x2D, 0x94, 0x0C,
                    0x8A, 0x98, 0x55, 0x07,
                    0x16, 0x64, 0x5B, 0x32,
                    0x82, 0x14, 0xB7, 0xA3,
                ],
            });
    }

    [Test]
    public async Task The_sample_AES_Uncompressed_database_has_the_expected_header_metadata() {
        //arrange
        using KdbxFileReader reader = new(GetKdbxPath("Database_AES_Uncompressed"));

        //act
        KdbxFile result = reader.Read();

        //assert
        await Assert
            .That(result.Header)
            .IsEquivalentTo(new KdbxHeader() {
                Signature1 = 0x9AA2D903,
                Signature2 = 0xB54BFB67,
                FormatVersion = 0x00040000,
                EncryptionAlgorithm = EncryptionAlgorithm.AES256,
                CompressionAlgorithm = CompressionAlgorithm.NoCompression,
                EncryptionIV = [
                    0x84, 0xB7, 0x05, 0x77, 0xD8, 0xD2, 0x7B, 0x32,
                    0x27, 0x3C, 0xA5, 0xB9, 0x10, 0x5B, 0x8B, 0x76,
                ],
                MasterSaltSeed = [
                    0xA4, 0xA6, 0x27, 0x7B, 0x3F, 0xA6, 0x6C, 0xB1,
                    0x0A, 0xAA, 0x6B, 0x1B, 0x49, 0xD6, 0x2F, 0x1D,
                    0xAD, 0x0B, 0xEF, 0xFA, 0xE9, 0xF0, 0xC0, 0xF5,
                    0xF5, 0x7F, 0x60, 0x2C, 0x3A, 0x48, 0x9A, 0x4C,
                ],
            });
    }

    [Test]
    public async Task The_sample_Chacha20_GZip_database_has_the_expected_header_metadata() {
        //arrange
        using KdbxFileReader reader = new(GetKdbxPath("Database_Chacha20_GZip"));

        //act
        KdbxFile result = reader.Read();

        //assert
        await Assert
            .That(result.Header)
            .IsEquivalentTo(new KdbxHeader() {
                Signature1 = 0x9AA2D903,
                Signature2 = 0xB54BFB67,
                FormatVersion = 0x00040000,
                EncryptionAlgorithm = EncryptionAlgorithm.ChaCha20,
                CompressionAlgorithm = CompressionAlgorithm.GZip,
                EncryptionIV = [
                    0xA3, 0x81, 0x7E, 0x31, 0xF6, 0x6B, 0x10, 0xA9,
                    0x3A, 0x1C, 0x19, 0x4C,
                ],
                MasterSaltSeed = [
                    0x24, 0xE2, 0x81, 0xCB, 0x12, 0x93, 0x20, 0xB3,
                    0x0C, 0xB4, 0x56, 0x64, 0x4F, 0xA2, 0x06, 0x20,
                    0xCF, 0xB8, 0x6D, 0x9C, 0xD2, 0x48, 0x60, 0x4B,
                    0x08, 0x8D, 0x19, 0x28, 0x3D, 0xA2, 0xF3, 0xF5,
                ],
            });
    }

    [Test]
    public async Task The_sample_Chacha20_Uncompressed_database_has_the_expected_header_metadata() {
        //arrange
        using KdbxFileReader reader = new(GetKdbxPath("Database_Chacha20_Uncompressed"));

        //act
        KdbxFile result = reader.Read();

        //assert
        await Assert
            .That(result.Header)
            .IsEquivalentTo(new KdbxHeader() {
                Signature1 = 0x9AA2D903,
                Signature2 = 0xB54BFB67,
                FormatVersion = 0x00040000,
                EncryptionAlgorithm = EncryptionAlgorithm.ChaCha20,
                CompressionAlgorithm = CompressionAlgorithm.NoCompression,
                EncryptionIV = [
                    0x7A, 0x3F, 0x1F, 0xD0, 0xE3, 0xA1, 0x6B, 0x0D,
                    0xD1, 0x21, 0xA3, 0x0E,
                ],
                MasterSaltSeed = [
                    0x5E, 0x4D, 0xE0, 0xC9, 0x4D, 0xBC, 0x3B, 0x11,
                    0xD0, 0xC0, 0xB0, 0x8A, 0x30, 0x2F, 0xDE, 0x83,
                    0x11, 0x24, 0xD1, 0xF5, 0xF1, 0x15, 0x2C, 0x21,
                    0xD7, 0x99, 0xBB, 0x86, 0x9F, 0xB8, 0x57, 0x4E,
                ],
            });
    }

    [Test]
    public async Task The_input_stream_stays_open_when_requested() {
        //arrange
        string kdbxPath = GetKdbxPath("Database_AES_GZip");
        await using Stream inputStream = File.OpenRead(kdbxPath);

        KdbxFileReader reader = new(inputStream, true);
        reader.Dispose();

        //assert
        await Assert
            .That(inputStream.CanRead)
            .IsTrue();
    }

    [Test]
    public async Task The_input_stream_is_closed_when_leaveOpen_is_false() {
        //arrange
        string kdbxPath = GetKdbxPath("Database_AES_GZip");
        await using Stream inputStream = File.OpenRead(kdbxPath);

        KdbxFileReader reader = new(inputStream, false);
        reader.Dispose();

        //assert
        await Assert
            .That(inputStream.CanRead)
            .IsFalse();
    }

    [Test]
    public async Task Read_throws_InvalidDataException_when_encryption_algorithm_is_unsupported() {
        await using MemoryStream stream = CreateHeader(
            new byte[16],
            masterSaltSeedLength: 32,
            encryptionIVLength: 16);

        using KdbxFileReader reader = new(stream, leaveOpen: true);

        await Assert
            .That(() => reader.Read())
            .Throws<InvalidDataException>();
    }

    [Test]
    public async Task Read_throws_InvalidDataException_when_master_salt_seed_has_invalid_length() {
        await using MemoryStream stream = CreateHeader(
            AesUuid,
            masterSaltSeedLength: 31,
            encryptionIVLength: 16);

        using KdbxFileReader reader = new(stream, leaveOpen: true);

        await Assert
            .That(() => reader.Read())
            .Throws<InvalidDataException>();
    }

    [Test]
    public async Task Read_throws_InvalidDataException_when_AES_IV_has_invalid_length() {
        await using MemoryStream stream = CreateHeader(
            AesUuid,
            masterSaltSeedLength: 32,
            encryptionIVLength: 15);

        using KdbxFileReader reader = new(stream, leaveOpen: true);

        await Assert
            .That(() => reader.Read())
            .Throws<InvalidDataException>();
    }

    [Test]
    public async Task Read_throws_InvalidDataException_when_ChaCha20_IV_has_invalid_length() {
        await using MemoryStream stream = CreateHeader(
            ChaCha20Uuid,
            masterSaltSeedLength: 32,
            encryptionIVLength: 11);

        using KdbxFileReader reader = new(stream, leaveOpen: true);

        await Assert
            .That(() => reader.Read())
            .Throws<InvalidDataException>();
    }

    private static string GetKdbxPath(string kdbxFileName) => Path.Combine(
        AppContext.BaseDirectory,
        "Samples",
        $"{kdbxFileName}.kdbx");

    private static MemoryStream CreateHeader(
        byte[] encryptionAlgorithm,
        int masterSaltSeedLength,
        int encryptionIVLength
    ) {
        MemoryStream stream = new();

        using (BinaryWriter writer = new(stream, System.Text.Encoding.UTF8, leaveOpen: true)) {
            writer.Write(0u);
            writer.Write(0u);
            writer.Write(0u);
            WriteField(writer, 2, encryptionAlgorithm);
            WriteField(writer, 3, [0, 0, 0, 0]);
            WriteField(writer, 4, new byte[masterSaltSeedLength]);
            WriteField(writer, 7, new byte[encryptionIVLength]);
            writer.Write((byte)0);
        }

        stream.Position = 0;

        return stream;

        static void WriteField(BinaryWriter writer, byte fieldId, byte[] value) {
            writer.Write(fieldId);
            writer.Write(value.Length);
            writer.Write(value);
        }
    }

    private static readonly byte[] AesUuid = [
        0x31, 0xC1, 0xF2, 0xE6, 0xBF, 0x71, 0x43, 0x50,
        0xBE, 0x58, 0x05, 0x21, 0x6A, 0xFC, 0x5A, 0xFF,
    ];

    private static readonly byte[] ChaCha20Uuid = [
        0xD6, 0x03, 0x8A, 0x2B, 0x8B, 0x6F, 0x4C, 0xB5,
        0xA5, 0x24, 0x33, 0x9A, 0x31, 0xDB, 0xB5, 0x9A,
    ];
}
