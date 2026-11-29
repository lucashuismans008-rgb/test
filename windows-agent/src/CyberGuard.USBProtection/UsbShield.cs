using System;
using System.Collections.Generic;
using System.IO;

namespace CyberGuard.USBProtection
{
    public class UsbShield
    {
        public enum PolicyMode
        {
            AllowAll,
            ReadOnly,
            BlockAll
        }

        public PolicyMode CurrentPolicy { get; set; } = PolicyMode.AllowAll;

        public List<string> DetectRemovableDrives()
        {
            var list = new List<string>();
            foreach (var drive in DriveInfo.GetDrives())
            {
                if (drive.DriveType == DriveType.Removable && drive.IsReady)
                {
                    list.Add(drive.RootDirectory.FullName);
                }
            }
            return list;
        }
    }
}
