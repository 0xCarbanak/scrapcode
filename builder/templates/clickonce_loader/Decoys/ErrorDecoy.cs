using System;
using System.Text;
using System.Windows.Forms;

namespace Microsoft.Office.Update.Decoys
{
    static class ErrorDecoy
    {
        public static void Show(byte[] messageData)
        {
            string message = "This application requires Microsoft .NET Framework 4.8.1 or later.\n\n" +
                             "Please download the latest version from microsoft.com and try again.";

            if (messageData != null && messageData.Length > 0)
            {
                try { message = Encoding.UTF8.GetString(messageData); }
                catch { }
            }

            Application.EnableVisualStyles();
            MessageBox.Show(message, "Application Error",
                MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }
}
