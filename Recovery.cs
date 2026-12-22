using System;
using System.IO;
using System.Linq;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

static class Recovery {
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode)]
    static extern bool GetVolumeNameForVolumeMountPoint(string mount,StringBuilder name,int length);
    public static string Volume(string root) {
        var name=new StringBuilder(128);
        if(!GetVolumeNameForVolumeMountPoint(root,name,name.Capacity)) throw new IOException("Volume unavailable.");
        return name.ToString();
    }
    static void Safe(string p) {
        if((File.GetAttributes(p)&(FileAttributes.ReparsePoint|FileAttributes.Offline))!=0)
            throw new IOException("Linked or offline entry.");
    }
    static string Digest(Stream s) {
        using(var sha=SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(s)).Replace("-","");
    }
    static string Digest(string path) {
        Safe(path);
        using(var file=File.OpenRead(path)) return Digest(file);
    }
    static IEnumerable<string> Tree(string dir,int depth=0) {
        Safe(dir);
        if(depth>48) throw new IOException("Deep tree.");
        foreach(string p in Directory.EnumerateFileSystemEntries(dir)){
            Safe(p);
            var n=Path.GetFileName(p);
            if(n.EndsWith(" ") || n.EndsWith(".") || Regex.IsMatch(n,@"(?i)^(CON|AUX|NUL|PRN|COM\d|LPT\d|CONIN\$|CONOUT\$) *(\.|$)|[\u202a-\u202e\u2066-\u2069:]"))
                throw new IOException("Unsupported filename.");
            yield return p;
            if(Directory.Exists(p)) foreach(string child in Tree(p,depth+1)) yield return child;
        }
    }
    public static string Locate(string root) {
        var nested=Path.Combine(root,@"Explorer\MAYUNDO");
        var direct=Path.Combine(root,"MAYUNDO");
        if(Directory.Exists(Path.Combine(root,"Explorer"))) Safe(Path.Combine(root,"Explorer"));
        if(Directory.Exists(nested) && Directory.Exists(direct)) throw new IOException("Multiple recovery folders.");
        return Directory.Exists(nested)?nested:Directory.Exists(direct)?direct:null;
    }
    public static int Run(string root,string id,string home,Action<string> progress) {
        if(!String.Equals(Path.GetPathRoot(root),root,StringComparison.OrdinalIgnoreCase) ||
           Volume(root)!=id || !Guard.Drives().Contains(root) ||
           new DriveInfo(home).DriveType!=DriveType.Fixed || Volume(Path.GetPathRoot(home))==id ||
           !new[]{"FAT32","exFAT"}.Contains(new DriveInfo(root).DriveFormat))
            throw new IOException("Use a supported USB and separate local backup.");
        return CopyAndMove(root,home,delegate {if(Volume(root)!=id) throw new IOException("Drive changed.");},progress);
    }
    internal static int CopyAndMove(string root,string home,Action check,Action<string> progress) {
        check();
        string src=Locate(root);
        if(src==null || File.Exists(Path.Combine(root,"USB-Explorer.exe"))) throw new IOException("Review drive first.");
        for(string dir=home;dir!=null;dir=Path.GetDirectoryName(dir)) Safe(dir);
        var items=Tree(src).Take(100001).ToList();
        if(items.Count==0 || items.Count>100000) throw new IOException("Unsupported inventory.");
        var top=Directory.GetFileSystemEntries(src);
        foreach(var p in top) {
            string dest=Path.Combine(root,Path.GetFileName(p));
            if(File.Exists(dest)||Directory.Exists(dest)) throw new IOException("Destination conflict.");
        }
        var files=items.Where(File.Exists).ToArray();
        long total=0;
        foreach(string f in files) {
            string ext=Path.GetExtension(f).ToLowerInvariant();
            if(!new[]{".jpg",".jpeg",".cr2",".png",".pdf",".docx",".xlsx",".pptx",".txt",".odt",".tmp",".device",".ini",".mp4",".mov",".heic",".dng",".nef",".wav",".mp3"}.Contains(ext))
                throw new IOException("Unreviewed file type.");
            if(ext==".ini" && (!Path.GetFileName(f).Equals("desktop.ini",StringComparison.OrdinalIgnoreCase) ||
                new FileInfo(f).Length>4096 || Regex.IsMatch(File.ReadAllText(f),@"(?i)icon|clsid|\\\\|https?:|@")))
                throw new IOException("Review folder settings.");
            total+=new FileInfo(f).Length;
        }
        if(files.Length==0 || new DriveInfo(home).AvailableFreeSpace<total+104857600L) throw new IOException("No files or insufficient space.");
        var backup=Directory.CreateDirectory(Path.Combine(home,"Recovery-"+Guid.NewGuid().ToString("N"))).FullName;
        var data=Directory.CreateDirectory(Path.Combine(backup,"Files")).FullName;
        var hashes=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
        byte[] buf=new byte[1048576];
        foreach(string p in items) {
            check(); Safe(p);
            string rel=p.Substring(src.Length+1), dest=Path.Combine(data,rel);
            if(Directory.Exists(p)){Directory.CreateDirectory(dest);continue;}
            progress("Backing up "+(hashes.Count+1)+" / "+files.Length);
            using(var input=File.OpenRead(p))
            using(var sha=SHA256.Create())
            using(var output=new FileStream(dest,FileMode.CreateNew,FileAccess.Write)) {
                int n;
                while((n=input.Read(buf,0,buf.Length))>0){
                    output.Write(buf,0,n);sha.TransformBlock(buf,0,n,null,0);
                }
                output.Flush(true);sha.TransformFinalBlock(buf,0,0);
                hashes.Add(rel,BitConverter.ToString(sha.Hash).Replace("-",""));
            }
            if(Digest(dest)!=hashes[rel] || Scanner.Known(hashes[rel])) throw new IOException("Review backup.");
            File.SetLastWriteTimeUtc(dest,File.GetLastWriteTimeUtc(p));
            File.SetAttributes(dest,File.GetAttributes(p));
        }
        if(hashes.Count!=files.Length || !new HashSet<string>(items).SetEquals(Tree(src))) throw new IOException("Inventory changed.");
        File.WriteAllLines(Path.Combine(backup,"private-checksums.txt"),hashes.Select(x=>x.Value+"  "+x.Key));
        progress("Backup verified. Restoring folders.");
        foreach(string p in top) {
            check(); Safe(p);
            var target=Path.Combine(root,Path.GetFileName(p));
            if(Directory.Exists(p)) Directory.Move(p,target); else File.Move(p,target);
        }
        int verified=0;
        foreach(var pair in hashes) {
            check();
            progress("Verifying restored files "+(++verified)+" / "+hashes.Count);
            if(Digest(Path.Combine(root,pair.Key))!=pair.Value) throw new IOException("Verification failed.");
        }
        check();
        Directory.Delete(src,false);
        var outer=Path.GetDirectoryName(src);
        if(!String.Equals(root,outer,StringComparison.OrdinalIgnoreCase) && !Directory.EnumerateFileSystemEntries(outer).Any()) Directory.Delete(outer,false);
        return verified;
    }
}
