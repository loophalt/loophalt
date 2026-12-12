// Fixture: predictable temporary file names (PATH003, C#).
//
// A Path.GetTempPath() path built from Environment.ProcessId,
// DateTime.Now ticks, a non-crypto Random or a counter is guessable,
// so a local attacker can pre-create a symlink at that path and
// redirect the write. This file must never be compiled or executed.

using System;
using System.IO;

class TempPaths
{
    static int counter;

    static string SavePid(string data)
    {
        var p = Path.Combine(Path.GetTempPath(), "app-" + Environment.ProcessId + ".tmp");
        File.WriteAllText(p, data);
        return p;
    }

    static string SaveDate(string data)
    {
        var p = Path.Combine(Path.GetTempPath(), "r-" + DateTime.Now.Ticks + ".tmp");
        File.Create(p);
        return p;
    }

    static string SaveRandom(string data)
    {
        var p = Path.Combine(Path.GetTempPath(), "rand-" + new Random().Next() + ".tmp");
        using (var fs = new FileStream(p, FileMode.Create))
        {
            fs.WriteByte(1);
        }
        return p;
    }

    static string SaveCounter(string data)
    {
        var p = Path.Combine(Path.GetTempPath(), "count-" + (counter++) + ".tmp");
        File.WriteAllText(p, data);
        return p;
    }

    static void SaveInline(string data)
    {
        File.WriteAllText(Path.Combine(Path.GetTempPath(), "inline-" + Environment.ProcessId), data);
    }

    static void SaveVariable(string data)
    {
        var dir = Path.GetTempPath();
        var id = Environment.ProcessId;
        var p = Path.Combine(dir, "var-" + id + ".tmp");
        File.WriteAllText(p, data);
    }

    static void SaveAppended(string data)
    {
        var p = Path.Combine(Path.GetTempPath(), "part-");
        p += Environment.ProcessId;
        File.WriteAllText(p, data);
    }
}
