using System;
using System.Drawing;
using System.Windows.Forms;
using System.Threading;

namespace Microsoft.Office.Update.Decoys
{
    static class InstallerDecoy
    {
        public static void Show()
        {
            Application.EnableVisualStyles();

            var form = new Form
            {
                Text = "Microsoft Office Update",
                Size = new Size(450, 180),
                FormBorderStyle = FormBorderStyle.FixedDialog,
                MaximizeBox = false,
                MinimizeBox = false,
                StartPosition = FormStartPosition.CenterScreen,
                BackColor = Color.White
            };

            var label = new Label
            {
                Text = "Installing update, please wait...",
                Location = new Point(20, 20),
                Size = new Size(400, 25),
                Font = new Font("Segoe UI", 10)
            };

            var progressBar = new ProgressBar
            {
                Location = new Point(20, 55),
                Size = new Size(395, 28),
                Style = ProgressBarStyle.Continuous,
                Minimum = 0,
                Maximum = 100
            };

            var statusLabel = new Label
            {
                Text = "Preparing...",
                Location = new Point(20, 95),
                Size = new Size(400, 20),
                Font = new Font("Segoe UI", 8.5f),
                ForeColor = Color.Gray
            };

            form.Controls.Add(label);
            form.Controls.Add(progressBar);
            form.Controls.Add(statusLabel);

            var timer = new System.Windows.Forms.Timer { Interval = 100 };
            int progress = 0;
            string[] phases = {
                "Downloading update...",
                "Verifying package...",
                "Extracting files...",
                "Installing components...",
                "Configuring settings...",
                "Finalizing..."
            };

            timer.Tick += (s, e) =>
            {
                progress++;
                if (progress > 100)
                {
                    timer.Stop();
                    label.Text = "Update installed successfully.";
                    statusLabel.Text = "You may close this window.";
                    progressBar.Value = 100;
                    Thread.Sleep(2000);
                    form.Close();
                    return;
                }
                progressBar.Value = progress;
                int phase = Math.Min(progress / 17, phases.Length - 1);
                statusLabel.Text = phases[phase];
            };

            form.Shown += (s, e) => timer.Start();
            Application.Run(form);
        }
    }
}
