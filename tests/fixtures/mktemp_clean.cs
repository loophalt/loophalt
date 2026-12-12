// Fixture: safe temporary file creation (PATH003 must stay silent).
//
// Path.GetTempFileName()/GetRandomFileName(), Guid-named files and a
// crypto RNG create the name randomly or atomically, so it cannot be
// squatted by a symlink race. This file must never be compiled or
// executed.

using System;
using System.IO;
using System.Security.Cryptography;

class SafeTempPaths
{
    static string SaveTempFileName(string data)
    {
        var p = Path.GetTempFileName();
        File.WriteAllText(p, data);
        return p;
    }

    static void SaveRandomFileName(string data)
    {
        var p = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        File.WriteAllText(p, data);
    }

    static void SaveGuid(string data)
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString() + ".tmp");
        File.WriteAllText(p, data);
    }

    static void SaveCrypto(string data)
    {
        var bytes = RandomNumberGenerator.GetBytes(8);
        var p = Path.Combine(Path.GetTempPath(), Convert.ToHexString(bytes) + ".tmp");
        File.WriteAllText(p, data);
    }

    static void SaveElsewhere(string data)
    {
        var p = "/var/log/app-" + Environment.ProcessId + ".log";
        File.WriteAllText(p, data);
    }

    static string SaveNoSink(string data)
    {
        return Path.Combine(Path.GetTempPath(), "up-" + Environment.ProcessId + ".tmp");
    }

    static void SaveReassigned(string data)
    {
        var p = Path.Combine(Path.GetTempPath(), "stale-" + Environment.ProcessId + ".tmp");
        p = Path.GetTempFileName();
        File.WriteAllText(p, data);
    }

    static void SaveSinkInString(string data)
    {
        var s = "File.WriteAllText(Path.Combine(Path.GetTempPath(), \"x-\" + Environment.ProcessId), data)";
        Console.WriteLine(s);
    }

    // Commented-out code must stay silent:
    // var p = Path.Combine(Path.GetTempPath(), "c-" + Environment.ProcessId); File.WriteAllText(p, data);
    /*
    var q = Path.Combine(Path.GetTempPath(), "m-" + Environment.ProcessId);
    File.WriteAllText(q, data);
    */
}
