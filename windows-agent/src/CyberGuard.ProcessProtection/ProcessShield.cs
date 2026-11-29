using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using CyberGuard.Core;

namespace CyberGuard.ProcessProtection
{
    public class ProcessShield
    {
        private static readonly HashSet<string> OfficeExecutables = new(StringComparer.OrdinalIgnoreCase)
        {
            "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"
        };

        private static readonly HashSet<string> SuspiciousChildren = new(StringComparer.OrdinalIgnoreCase)
        {
            "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "certutil.exe"
        };

        public bool CheckProcessAnomaly(string parentName, string childName, out string reason)
        {
            reason = string.Empty;
            if (OfficeExecutables.Contains(parentName) && SuspiciousChildren.Contains(childName))
            {
                reason = $"Malicious Child Process Spawning: Office application ({parentName}) spawned script shell ({childName})";
                return true;
            }
            return false;
        }

        public bool TerminateProcess(int pid)
        {
            try
            {
                var proc = Process.GetProcessById(pid);
                proc.Kill(entireProcessTree: true);
                return true;
            }
            catch
            {
                return false;
            }
        }
    }
}
