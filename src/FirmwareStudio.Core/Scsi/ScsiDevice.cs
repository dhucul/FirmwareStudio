using System.Runtime.InteropServices;
using FirmwareStudio.Core.Logging;

namespace FirmwareStudio.Core.Scsi;

/// <summary>
/// A handle to one optical drive, opened for SCSI pass-through. All commands go through
/// <see cref="SendCommand"/>, which marshals the SPTD block, issues the IOCTL, decodes status/sense,
/// and reports the command to the logger. The instance is not thread-safe; use one drive per worker.
/// </summary>
public sealed class ScsiDevice : IScsiDevice, IDisposable
{
    private readonly IntPtr _handle;
    private readonly IScsiLogger _logger;
    private bool _disposed;

    private int? _alignmentMask;

    // StorageAdapterProperty, PropertyStandardQuery. The fifth DWORD is AlignmentMask.
    private int AlignmentMask()
    {
        if (_alignmentMask is int known) return known;
        byte[] query = new byte[12], descriptor = new byte[256];
        query[0] = 1;
        if (!Native.DeviceIoControlBytes(_handle, Native.IOCTL_STORAGE_QUERY_PROPERTY, query,
            (uint)query.Length, descriptor, (uint)descriptor.Length, out uint received, IntPtr.Zero))
            throw new IOException("Could not query adapter alignment.", new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()));
        if (received < 20 || BitConverter.ToUInt32(descriptor, 4) < 20)
            throw new InvalidDataException("Incomplete adapter descriptor.");
        uint mask = BitConverter.ToUInt32(descriptor, 16);
        if (mask >= Environment.SystemPageSize || (mask & (mask + 1)) != 0)
            throw new InvalidDataException("Unsupported storage adapter alignment.");
        _alignmentMask = (int)mask;
        return (int)mask;
    }

    // The owning allocation is separate from its aligned data pointer.
    private IntPtr AllocateTransfer(byte[] bytes, out IntPtr owner)
    {
        int mask = AlignmentMask();
        owner = Marshal.AllocHGlobal(checked(bytes.Length + mask));
        IntPtr aligned = (IntPtr)((owner.ToInt64() + mask) & ~(long)mask);
        Marshal.Copy(bytes, 0, aligned, bytes.Length);
        return aligned;
    }

    public char DriveLetter { get; }

    private ScsiDevice(IntPtr handle, char driveLetter, IScsiLogger logger)
    {
        _handle = handle;
        DriveLetter = driveLetter;
        _logger = logger;
    }

    /// <summary>Open <c>\\.\X:</c> for pass-through. Requires administrator rights.</summary>
    public static ScsiDevice Open(char driveLetter, IScsiLogger logger)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("SCSI pass-through is Windows-only.");

        string path = $@"\\.\{char.ToUpperInvariant(driveLetter)}:";
        IntPtr h = Native.CreateFileW(path,
            Native.GENERIC_READ | Native.GENERIC_WRITE,
            Native.FILE_SHARE_READ | Native.FILE_SHARE_WRITE,
            IntPtr.Zero, Native.OPEN_EXISTING, 0, IntPtr.Zero);

        if (h == Native.INVALID_HANDLE_VALUE)
            throw new ScsiOpenException(driveLetter, Marshal.GetLastWin32Error());

        try
        {
            logger.Info($"Opened drive {char.ToUpperInvariant(driveLetter)}: for pass-through.");
            return new ScsiDevice(h, driveLetter, logger);
        }
        catch { Native.CloseHandle(h); throw; }
    }

    /// <summary>
    /// Issue one CDB. <paramref name="data"/> is the transfer buffer (data-in reads land here; pass a
    /// zeroed buffer of the expected length). Returns the decoded result; never throws on SCSI errors —
    /// inspect <see cref="ScsiResult.Good"/> / <see cref="ScsiResult.Accepted"/>.
    /// </summary>
    public ScsiResult SendCommand(byte[] cdb, ScsiDirection dir, byte[]? data,
        int timeoutSec = 15, string? note = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(timeoutSec);
        if (cdb.Length is 0 or > 16)
            throw new ArgumentException("CDB length must be 1..16 bytes.", nameof(cdb));

        byte[] dataBuf = data ?? Array.Empty<byte>();

        // Guardrail: the ATAPI transfer byte-count is 16-bit, so a single data-in read of more than 0xFFFE
        // bytes truncates in the transport — a request of exactly 0x10000 comes back GOOD with 0 bytes
        // transferred (empirically verified via the Smoke `sweep`). That silent-zeros failure is exactly what
        // once made a working cache read look like an "empty drive". Callers must chunk below 0xFFFF; if one
        // slips through, warn loudly so it is never again mistaken for an unsupported/empty drive.
        if (dir == ScsiDirection.In && dataBuf.Length > 0xFFFE)
            _logger.Info($"WARNING: data-in transfer of {dataBuf.Length:N0} bytes exceeds the 16-bit ATAPI " +
                         "limit (0xFFFE); the drive will likely return 0 bytes. Chunk the read below 0xFFFF.");

        _logger.Info($"Issuing {Convert.ToHexString(cdb)} | {dir} req={dataBuf.Length}" +
                     (note is null ? "" : $" [{note}]"));
        var block = new Native.SCSI_PASS_THROUGH_DIRECT_WITH_SENSE
        {
            Sptd = new Native.SCSI_PASS_THROUGH_DIRECT
            {
                Length = (ushort)Marshal.SizeOf<Native.SCSI_PASS_THROUGH_DIRECT>(),
                CdbLength = (byte)cdb.Length,
                SenseInfoLength = 32,
                DataIn = DirByte(dir),
                DataTransferLength = (uint)dataBuf.Length,
                TimeOutValue = (uint)timeoutSec,
                SenseInfoOffset = (uint)Marshal.OffsetOf<Native.SCSI_PASS_THROUGH_DIRECT_WITH_SENSE>(
                    nameof(Native.SCSI_PASS_THROUGH_DIRECT_WITH_SENSE.Sense)),
                Cdb = new byte[16],
                DataBuffer = IntPtr.Zero,
            },
            Sense = new byte[32],
        };
        Array.Copy(cdb, block.Sptd.Cdb, cdb.Length);

        IntPtr transferOwner = IntPtr.Zero;
        IntPtr p = IntPtr.Zero;
        bool ioOk;
        int win32 = 0;
        byte status;
        byte[] sense;
        uint transferred;

        try
        {
            if (dataBuf.Length > 0)
            {
                block.Sptd.DataBuffer = AllocateTransfer(dataBuf, out transferOwner);
            }

            int size = Marshal.SizeOf<Native.SCSI_PASS_THROUGH_DIRECT_WITH_SENSE>();
            p = Marshal.AllocHGlobal(size);
            Marshal.StructureToPtr(block, p, false);

            ioOk = Native.DeviceIoControl(_handle, Native.IOCTL_SCSI_PASS_THROUGH_DIRECT,
                p, (uint)size, p, (uint)size, out uint returned, IntPtr.Zero);
            if (!ioOk) win32 = Marshal.GetLastWin32Error();

            var outBlock = Marshal.PtrToStructure<Native.SCSI_PASS_THROUGH_DIRECT_WITH_SENSE>(p);
            if (ioOk && returned < block.Sptd.Length) throw new InvalidDataException("Incomplete SCSI response header.");
            status = outBlock.Sptd.ScsiStatus;
            int available = (int)Math.Min(32L, Math.Max(0L, (long)returned - block.Sptd.SenseInfoOffset));
            int senseLength = Math.Min(available, (int)outBlock.Sptd.SenseInfoLength);
            sense = ioOk && status == 2 ? outBlock.Sense[..senseLength] : [];
            transferred = ioOk ? outBlock.Sptd.DataTransferLength : 0;
            if (dir == ScsiDirection.In && transferred > 0 && transferred <= dataBuf.Length)
                Marshal.Copy(block.Sptd.DataBuffer, dataBuf, 0, (int)transferred);
        }
        finally
        {
            if (p != IntPtr.Zero) Marshal.FreeHGlobal(p);
            if (transferOwner != IntPtr.Zero) Marshal.FreeHGlobal(transferOwner);
        }

        var result = new ScsiResult
        {
            Cdb = (byte[])cdb.Clone(),
            Direction = dir,
            RequestedLength = dataBuf.Length,
            TransferredLength = (int)transferred,
            ScsiStatus = status,
            SenseBytes = sense,
            Data = dataBuf.Length > 0 ? dataBuf : null,
            DeviceIoOk = ioOk,
            Win32Error = win32,
            Note = note,
        };

        var s = result.SenseInfo;
        _logger.OnCommand(new CommandLogEntry(
            DateTime.UtcNow, result.CdbHex, dir, result.RequestedLength, result.TransferredLength,
            status, s.Key, s.Asc, s.Ascq, ioOk, win32, result.StatusText, note));

        return result;
    }

    private static byte DirByte(ScsiDirection d) => d switch
    {
        ScsiDirection.In => Native.SCSI_IOCTL_DATA_IN,
        ScsiDirection.Out => Native.SCSI_IOCTL_DATA_OUT,
        _ => Native.SCSI_IOCTL_DATA_UNSPECIFIED,
    };

    /// <summary>
    /// Verify the marshalled pass-through layouts match the OS ABI before any result is trusted: the SPTD
    /// struct is 56 bytes with sense at offset 56, and ATA_PASS_THROUGH_DIRECT is 48 bytes. Returns null if
    /// OK, else a description of the mismatch.
    /// </summary>
    public static string? VerifyLayout()
    {
        int size = Marshal.SizeOf<Native.SCSI_PASS_THROUGH_DIRECT>();
        int senseOff = (int)Marshal.OffsetOf<Native.SCSI_PASS_THROUGH_DIRECT_WITH_SENSE>(
            nameof(Native.SCSI_PASS_THROUGH_DIRECT_WITH_SENSE.Sense));
        if (size != 56) return $"SCSI_PASS_THROUGH_DIRECT is {size} bytes, expected 56 (x64 build required).";
        if (senseOff != 56) return $"Sense offset is {senseOff}, expected 56.";
        int ataSize = Marshal.SizeOf<Native.ATA_PASS_THROUGH_DIRECT>();
        if (ataSize != 48) return $"ATA_PASS_THROUGH_DIRECT is {ataSize} bytes, expected 48 (x64 build required).";
        return null;
    }

    /// <summary>
    /// Issue one <b>raw ATA</b> command via <c>IOCTL_ATA_PASS_THROUGH_DIRECT</c> (the non-packet, task-file
    /// channel that a PortIO/DOS flasher uses), as opposed to the ATAPI/SCSI packets of
    /// <see cref="SendCommand"/>. <paramref name="taskFile"/> is the 8-byte ATA control block (see
    /// <see cref="Native.ATA_PASS_THROUGH_DIRECT"/>). Read-only callers pass <paramref name="dataIn"/>=true.
    /// This is exploratory: many storage drivers refuse raw (non-packet) ATA commands to an ATAPI optical
    /// device, in which case <see cref="AtaResult.IoOk"/> is false with a Win32 error.
    /// </summary>
    public AtaResult SendAta(byte[] taskFile, bool dataIn, byte[]? data, int timeoutSec = 10, string? note = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(timeoutSec);
        if (taskFile.Length != 8) throw new ArgumentException("ATA task file must be 8 bytes.", nameof(taskFile));

        byte[] dataBuf = data ?? Array.Empty<byte>();
        ushort flags = dataBuf.Length == 0
            ? (ushort)0
            : (ushort)(dataIn ? Native.ATA_FLAGS_DATA_IN : Native.ATA_FLAGS_DATA_OUT);

        var apt = new Native.ATA_PASS_THROUGH_DIRECT
        {
            Length = (ushort)Marshal.SizeOf<Native.ATA_PASS_THROUGH_DIRECT>(),
            AtaFlags = flags,
            DataTransferLength = (uint)dataBuf.Length,
            TimeOutValue = (uint)timeoutSec,
            DataBuffer = IntPtr.Zero,
            PreviousTaskFile = new byte[8],
            CurrentTaskFile = (byte[])taskFile.Clone(),
        };

        IntPtr transferOwner = IntPtr.Zero;
        IntPtr p = IntPtr.Zero;
        bool ioOk;
        int win32 = 0;
        byte status, error;
        byte[]? outData = null;

        try
        {
            if (dataBuf.Length > 0)
            {
                apt.DataBuffer = AllocateTransfer(dataBuf, out transferOwner);
            }

            int size = Marshal.SizeOf<Native.ATA_PASS_THROUGH_DIRECT>();
            p = Marshal.AllocHGlobal(size);
            Marshal.StructureToPtr(apt, p, false);

            ioOk = Native.DeviceIoControl(_handle, Native.IOCTL_ATA_PASS_THROUGH_DIRECT,
                p, (uint)size, p, (uint)size, out uint returned, IntPtr.Zero);
            if (!ioOk) win32 = Marshal.GetLastWin32Error();

            var outApt = Marshal.PtrToStructure<Native.ATA_PASS_THROUGH_DIRECT>(p);
            error = outApt.CurrentTaskFile is { Length: 8 } tf ? tf[0] : (byte)0;   // Error register on return
            status = outApt.CurrentTaskFile is { Length: 8 } tf2 ? tf2[6] : (byte)0; // Status register on return
            if (ioOk && returned < apt.Length) throw new InvalidDataException("Incomplete ATA response header.");
            if (ioOk && dataIn && dataBuf.Length > 0)
            {
                uint count = outApt.DataTransferLength;
                if (count > dataBuf.Length) throw new InvalidDataException("Invalid ATA transfer count.");
                if (count > 0) Marshal.Copy(apt.DataBuffer, dataBuf, 0, (int)count);
                outData = count == dataBuf.Length ? dataBuf : dataBuf[..(int)count];
            }
        }
        finally
        {
            if (p != IntPtr.Zero) Marshal.FreeHGlobal(p);
            if (transferOwner != IntPtr.Zero) Marshal.FreeHGlobal(transferOwner);
        }

        _logger.Info($"ATA cmd=0x{taskFile[6]:X2} → ioOk={ioOk} status=0x{status:X2} error=0x{error:X2}" +
                     (win32 != 0 ? $" win32={win32}" : "") + (note is null ? "" : $" [{note}]"));
        return new AtaResult(ioOk, win32, status, error, outData);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        if (_handle != Native.INVALID_HANDLE_VALUE && _handle != IntPtr.Zero)
            Native.CloseHandle(_handle);
    }
}

/// <summary>Outcome of a raw ATA pass-through command. <see cref="IoOk"/> false ⇒ the driver refused it.</summary>
public sealed record AtaResult(bool IoOk, int Win32Error, byte Status, byte Error, byte[]? Data)
{
    public bool DriveError => (Status & 0x01) != 0;   // ATA STATUS bit 0 = ERR
}
