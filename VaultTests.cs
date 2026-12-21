using System;
using System.IO;
using System.Security.Cryptography;

public static class VaultTests
{
    static void Reject(Action action)
    {
        try { action(); }
        catch (IOException) { return; }
        catch (System.ComponentModel.Win32Exception) { return; }
        catch (CryptographicException) { return; }
        throw new Exception("Unsafe operation accepted.");
    }
    public static void Run(string tempDir)
    {
        string root = Directory.CreateDirectory(Path.Combine(tempDir, Guid.NewGuid().ToString("N"))).FullName;
        string a = Path.Combine(root,"note.txt"), b = a+".txt", v = a+".mgq", r = a+".disabled";
        File.WriteAllText(a,"fixture");
        Vault.Backup(a,b);
        File.WriteAllText(b,"keep");
        Reject(delegate { Vault.Backup(a,b); });
        Reject(delegate { Vault.Quarantine(a,new string('0',64),root); });
        File.WriteAllBytes(v,ProtectedData.Protect(File.ReadAllBytes(a),null,DataProtectionScope.CurrentUser));
        Reject(delegate { Vault.Restore(v,a+".exe"); });
        Vault.Restore(v,r);
        Reject(delegate { Vault.Restore(v,r); });
        File.WriteAllText(v,"corrupt");
        Reject(delegate { Vault.Restore(v,r+".disabled"); });
        if (File.ReadAllText(a)!="fixture" || File.ReadAllText(r)!="fixture" || File.ReadAllText(b)!="keep" ||
            File.Exists(r+".disabled")) throw new Exception("Vault verification failed.");
    }
}
