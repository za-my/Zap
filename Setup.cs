using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Windows.Forms;

[assembly: AssemblyTitle("Zap Setup")]
[assembly: AssemblyProduct("Zap")]

static class Setup
{
    static readonly bool Russian = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "ru";
    static string TextFor(string ru, string en) { return Russian ? ru : en; }

    [STAThread]
    static int Main(string[] args)
    {
        bool verify = args.Length == 1 && args[0] == "/verify";
        if (args.Length != 0 && !verify) return 2;

        var app = Assembly.GetExecutingAssembly();
        string title = "Zap " + app.GetName().Version.ToString(3);
        string destination = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", "Zap");
        if (!verify && MessageBox.Show(TextFor(
            "Установить или обновить Zap для текущего пользователя?\n\nЗакройте Zap через меню в трее. Установщик добавит ярлык в меню «Пуск». Профиль сохранится.",
            "Install or update Zap for this user?\n\nQuit Zap from the tray first. Setup will add a Start menu shortcut and keep your profile.")
            + "\n\n" + destination, title, MessageBoxButtons.OKCancel, MessageBoxIcon.Information) != DialogResult.OK)
            return 1223;

        string folder = Path.Combine(Path.GetTempPath(), "Zap-" + Guid.NewGuid().ToString("N"));
        try
        {
            using (var stream = app.GetManifestResourceStream("Zap.zip"))
            using (var archive = new ZipArchive(stream, ZipArchiveMode.Read))
                archive.ExtractToDirectory(folder);

            var start = new ProcessStartInfo {
                FileName = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
                Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"" +
                    Path.Combine(folder, "Install.ps1") + "\"" + (verify ? " -CheckOnly" : ""),
                WorkingDirectory = folder,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardError = true
            };
            using (var process = Process.Start(start))
            {
                string error = process.StandardError.ReadToEnd();
                process.WaitForExit();
                if (process.ExitCode != 0)
                    throw new InvalidOperationException(error);
            }
            if (!verify)
                MessageBox.Show(TextFor("Zap установлен. Откройте его из меню «Пуск».",
                    "Zap is installed. Open it from the Start menu."), title);
            return 0;
        }
        catch (Exception error)
        {
            if (!verify)
                MessageBox.Show(TextFor("Установка не удалась.", "Setup failed.") + "\n\n" + error.Message,
                    title, MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
        finally
        {
            try { if (Directory.Exists(folder)) Directory.Delete(folder, true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }
}
