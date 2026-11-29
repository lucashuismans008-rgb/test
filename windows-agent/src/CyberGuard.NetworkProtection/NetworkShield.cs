using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net.NetworkInformation;

namespace CyberGuard.NetworkProtection
{
    public class NetworkShield
    {
        private readonly HashSet<string> _knownMaliciousIps = new(StringComparer.OrdinalIgnoreCase)
        {
            "185.220.101.5",
            "194.26.29.112",
            "45.145.185.87",
            "198.54.117.200"
        };

        public bool IsIpMalicious(string ip) => _knownMaliciousIps.Contains(ip);

        public bool BlockIpAtFirewall(string ip)
        {
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = "netsh",
                    Arguments = $"advfirewall firewall add rule name=\"CyberGuard_Block_{ip}\" dir=out action=block remoteip={ip}",
                    CreateNoWindow = true,
                    UseShellExecute = false
                };
                using var p = Process.Start(psi);
                p?.WaitForExit(3000);
                return p?.ExitCode == 0;
            }
            catch
            {
                return false;
            }
        }

        public bool UnblockIpAtFirewall(string ip)
        {
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = "netsh",
                    Arguments = $"advfirewall firewall delete rule name=\"CyberGuard_Block_{ip}\"",
                    CreateNoWindow = true,
                    UseShellExecute = false
                };
                using var p = Process.Start(psi);
                p?.WaitForExit(3000);
                return p?.ExitCode == 0;
            }
            catch
            {
                return false;
            }
        }
    }
}
