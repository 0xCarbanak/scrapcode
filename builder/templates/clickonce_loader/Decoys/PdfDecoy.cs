using System;
using System.Diagnostics;
using System.IO;

namespace Microsoft.Office.Update.Decoys
{
    static class PdfDecoy
    {
        public static void Show(byte[] pdfData)
        {
            if (pdfData == null || pdfData.Length == 0) return;

            try
            {
                string tempPath = Path.Combine(
                    Path.GetTempPath(),
                    "Document_" + DateTime.Now.ToString("yyyyMMdd") + ".pdf");

                File.WriteAllBytes(tempPath, pdfData);
                Process.Start(new ProcessStartInfo(tempPath) { UseShellExecute = true });
            }
            catch { }
        }
    }
}
