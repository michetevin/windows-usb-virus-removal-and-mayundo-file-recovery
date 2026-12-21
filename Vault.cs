using System;
using System.IO;
using System.ComponentModel;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class Vault
{
    const int Limit = 64 * 1024 * 1024;
    const uint Read = 0x80000000, Write = 0x40000000, Delete = 0x10000;
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr security,
        uint creation, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle file, [Out] uint[] info);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool SetFileInformationByHandle(SafeFileHandle file, int type, ref int value, int size);

    static string Local(string path)
    {
        if (String.IsNullOrWhiteSpace(path) || path.Length < 3 || path[1] != ':' ||
            path[2] != '\\' || path.IndexOf(':', 2) >= 0 || path.IndexOf('/') >= 0)
            throw new IOException("Choose a full local file path.");
        string full = Path.GetFullPath(path);
        DriveType drive = new DriveInfo(full.Substring(0,3)).DriveType;
        if (drive != DriveType.Fixed && drive != DriveType.Removable)
            throw new IOException("Choose a local drive.");
        foreach (string part in full.Substring(3).Split('\\'))
            if (part.EndsWith(" ") || part.EndsWith(".") ||
                System.Text.RegularExpressions.Regex.IsMatch(part, @"^(CON|PRN|AUX|NUL|COM\d|LPT\d|CONIN\$|CONOUT\$) *(\.|$)", System.Text.RegularExpressions.RegexOptions.IgnoreCase))
                throw new IOException("Unsupported file name.");
        return full;
    }

    // Keep each directory open without delete sharing until the operation finishes.
    sealed class Pins : IDisposable
    {
        readonly List<SafeFileHandle> held = new List<SafeFileHandle>();
        public void Dispose() { foreach (var h in held) h.Dispose(); }
        public void Pin(string directory, bool create)
        {
            if (directory.Length <= 3) return;
            Pin(Path.GetDirectoryName(directory), create);
            if (create && !Directory.Exists(directory)) Directory.CreateDirectory(directory);
            held.Add(Open(directory, true, false, false));
        }
    }

    static SafeFileHandle Open(string path, bool dir, bool create, bool remove)
    {
        uint access = dir ? 0x80u : Read | (create ? Write : 0u) | (remove ? Delete : 0u);
        var h = CreateFile(path, access, dir ? 3u : 0u, IntPtr.Zero, create ? 1u : 3u,
            0x00200000u | (dir ? 0x02000000u : 0x80u), IntPtr.Zero);
        if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            uint[] info = new uint[13]; // BY_HANDLE_FILE_INFORMATION
            if (!GetFileInformationByHandle(h, info)) throw new Win32Exception(Marshal.GetLastWin32Error());
            if ((info[0] & 0x410) != (dir ? 0x10u : 0u) || (!dir && info[10] != 1))
                throw new IOException("Links and special files are unsupported.");
            return h;
        }
        catch { h.Dispose(); throw; }
    }

    static FileStream Input(string path, bool remove)
    {
        return new FileStream(Open(path, false, false, remove), FileAccess.Read);
    }

    static byte[] Bytes(Stream input, int max)
    {
        if (input.Length > max) throw new IOException("File exceeds the vault size limit.");
        byte[] b = new byte[(int)input.Length];
        for (int i = 0; i < b.Length;)
        {
            int n = input.Read(b, i, b.Length-i);
            if (n == 0) throw new EndOfStreamException();
            i += n;
        }
        return b;
    }

    static string Digest(byte[] data)
    {
        using (var sha = SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(data)).Replace("-", "");
    }
    static byte[] Unseal(Stream s)
    {
        byte[] data = ProtectedData.Unprotect(Bytes(s, Limit + 65536), null, DataProtectionScope.CurrentUser);
        if (data.Length > Limit) throw new IOException("Invalid vault file.");
        return data;
    }
    static void MarkDeleted(FileStream file)
    {
        int yes = 1;
        if (!SetFileInformationByHandle(file.SafeFileHandle, 4, ref yes, 4))
            throw new Win32Exception(Marshal.GetLastWin32Error());
    }

    static void Save(string path, byte[] data, bool encrypt, FileStream original)
    {
        using (var output = new FileStream(Open(path, false, true, true), FileAccess.ReadWrite))
        {
            try
            {
                byte[] b = encrypt ? ProtectedData.Protect(data, null, DataProtectionScope.CurrentUser) : data;
                output.Write(b, 0, b.Length);
                output.Flush(true);
                output.Position = 0;
                if (Digest(data) != Digest(encrypt ? Unseal(output) : Bytes(output, Limit)))
                    throw new IOException("Verification failed.");
            }
            catch { MarkDeleted(output); throw; }
            // Keep the verified copy even if deletion fails.
            if (original != null) MarkDeleted(original);
        }
    }

    public static string Quarantine(string path, string hash, string vaultDir)
    {
        if (String.IsNullOrEmpty(hash) || !Scanner.Known(hash)) throw new IOException("Unknown signature.");
        path = Local(path);
        string target = Local(Path.Combine(vaultDir, Guid.NewGuid().ToString("N") + ".mgq"));
        using (var pins = new Pins())
        {
            pins.Pin(Path.GetDirectoryName(path), false);
            using (var input = Input(path, true))
            {
                byte[] data = Bytes(input, Limit);
                if (!String.Equals(hash, Digest(data), StringComparison.OrdinalIgnoreCase))
                    throw new IOException("File changed since scan.");
                pins.Pin(Path.GetDirectoryName(target), true);
                Save(target, data, true, input);
            }
        }
        return target;
    }

    public static void Restore(string vaultFile, string destination)
    {
        if (!String.Equals(Path.GetExtension(Local(destination)), ".disabled", StringComparison.OrdinalIgnoreCase))
            throw new IOException("Restore with a .disabled extension.");
        Copy(vaultFile, destination, true);
    }
    public static void Backup(string source, string destination) { Copy(source, destination, false); }
    static void Copy(string source, string destination, bool restore)
    {
        source = Local(source);
        destination = Local(destination);
        using (var pins = new Pins())
        {
            pins.Pin(Path.GetDirectoryName(source), false);
            pins.Pin(Path.GetDirectoryName(destination), false);
            using (var input = Input(source, false))
                Save(destination, restore ? Unseal(input) : Bytes(input, Limit), false, null);
        }
    }
}

