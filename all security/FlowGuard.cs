/* MEMBER 4 - GUI FLOW CONTROL HELPER
   - Blocks export / save / print / copy of Secret and Top Secret data (decision is made by
     dbo.usp_Flow_CheckGuiAction in SQL Server, the GUI only enforces it).
   - Disables copy/paste, context menu and screen capture on Secret panels.
   Requires: System.Data.SqlClient (built into .NET Framework; NuGet package on .NET 6+). */
using System;
using System.Data;
using System.Data.SqlClient;
using System.Drawing;
using System.Drawing.Printing;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;

namespace SRMS
{
    public static class FlowGuard
    {
        [DllImport("user32.dll")]
        private static extern bool SetWindowDisplayAffinity(IntPtr hWnd, uint dwAffinity);
        private const uint WDA_EXCLUDEFROMCAPTURE = 0x11;   // Windows 10 2004+ (older: shows black window)

        /* ---------- database helpers (stored procedures only) ---------- */
        public static DataTable Query(string connStr, string proc, params SqlParameter[] parameters)
        {
            using (SqlConnection cn = new SqlConnection(connStr))
            using (SqlCommand cmd = new SqlCommand(proc, cn))
            {
                cmd.CommandType = CommandType.StoredProcedure;
                if (parameters != null && parameters.Length > 0) cmd.Parameters.AddRange(parameters);
                DataTable dt = new DataTable();
                using (SqlDataAdapter da = new SqlDataAdapter(cmd)) da.Fill(dt);
                return dt;
            }
        }

        public static SqlParameter P(string name, object value)
        {
            return new SqlParameter(name, value == null ? DBNull.Value : value);
        }

        /* Classification of an object (1-4). Fails closed: unknown/error => Secret (3). */
        public static int GetClassification(string connStr, string objectName)
        {
            try
            {
                DataTable dt = Query(connStr, "dbo.usp_Flow_GetClassification", P("@ObjectName", objectName));
                return Convert.ToInt32(dt.Rows[0]["Classification"]);
            }
            catch (Exception) { return 3; }
        }

        /* Ask SQL Server whether EXPORT / SAVE / PRINT / COPY is allowed. */
        public static bool IsActionAllowed(string connStr, int userId, string objectName, string action, out string message)
        {
            try
            {
                Query(connStr, "dbo.usp_Flow_CheckGuiAction",
                      P("@UserID", userId), P("@ObjectName", objectName), P("@ActionName", action));
                message = "Allowed";
                return true;
            }
            catch (SqlException ex) { message = ex.Message; return false; }
        }

        /* ---------- copy / paste / capture protection ---------- */
        public static void Protect(Control c)
        {
            DataGridView grid = c as DataGridView;
            if (grid != null)
            {
                grid.ClipboardCopyMode = DataGridViewClipboardCopyMode.Disable;
                grid.ContextMenuStrip = new ContextMenuStrip();      // empty menu: no Copy item
                grid.KeyDown += BlockClipboardKeys;
            }
            TextBoxBase tb = c as TextBoxBase;
            if (tb != null)
            {
                tb.ShortcutsEnabled = false;                          // no Ctrl+C / Ctrl+V / right-click menu
                tb.ContextMenuStrip = new ContextMenuStrip();
            }
            foreach (Control child in c.Controls) Protect(child);

            Form f = c.FindForm();
            if (f != null) ProtectForm(f);
            else c.ParentChanged += delegate { Form ff = c.FindForm(); if (ff != null) ProtectForm(ff); };
        }

        private static void BlockClipboardKeys(object sender, KeyEventArgs e)
        {
            bool ctrl = e.Control;
            if ((ctrl && (e.KeyCode == Keys.C || e.KeyCode == Keys.X || e.KeyCode == Keys.Insert ||
                          e.KeyCode == Keys.A || e.KeyCode == Keys.P || e.KeyCode == Keys.S)) ||
                (e.Shift && e.KeyCode == Keys.Delete))
            {
                e.Handled = true;
                e.SuppressKeyPress = true;
                SafeClearClipboard();
            }
        }

        private static void SafeClearClipboard()
        {
            try { Clipboard.Clear(); } catch (Exception) { }
        }

        private static readonly System.Collections.Generic.HashSet<Form> _protectedForms =
            new System.Collections.Generic.HashSet<Form>();

        /* Excludes the window from screenshots/screen sharing and clears the clipboard on PrintScreen. */
        public static void ProtectForm(Form f)
        {
            if (_protectedForms.Contains(f)) return;
            _protectedForms.Add(f);
            f.KeyPreview = true;
            f.KeyUp += delegate (object s, KeyEventArgs e)
            {
                if (e.KeyCode == Keys.PrintScreen) SafeClearClipboard();
            };
            f.FormClosed += delegate { _protectedForms.Remove(f); };
            if (f.IsHandleCreated) ApplyAffinity(f);
            else f.HandleCreated += delegate { ApplyAffinity(f); };
        }

        /* true = Secret windows cannot be screenshotted / screen-shared (default).
           The demo launcher can set it to false ONLY to take report screenshots. */
        public static bool BlockScreenCapture = true;

        private static void ApplyAffinity(Form f)
        {
            if (!BlockScreenCapture) return;
            try { SetWindowDisplayAffinity(f.Handle, WDA_EXCLUDEFROMCAPTURE); } catch (Exception) { }
        }

        /* ---------- guarded Export / Save / Print / Copy ---------- */
        public static void RunAction(IWin32Window owner, DataGridView grid, string connStr, int userId,
                                     string objectName, string action)
        {
            string msg;
            if (!IsActionAllowed(connStr, userId, objectName, action, out msg))
            {
                SafeClearClipboard();
                MessageBox.Show(owner, msg, "Flow Control - action blocked", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            string csv = GridToCsv(grid);
            switch (action.ToUpperInvariant())
            {
                case "EXPORT":
                case "SAVE":
                    using (SaveFileDialog dlg = new SaveFileDialog())
                    {
                        dlg.Filter = "CSV file (*.csv)|*.csv";
                        dlg.FileName = objectName + ".csv";
                        if (dlg.ShowDialog(owner) == DialogResult.OK)
                            File.WriteAllText(dlg.FileName, csv, Encoding.UTF8);
                    }
                    break;
                case "COPY":
                    Clipboard.SetText(csv.Length == 0 ? " " : csv);
                    break;
                case "PRINT":
                    PrintDocument pd = new PrintDocument();
                    pd.PrintPage += delegate (object s, PrintPageEventArgs e)
                    {
                        using (Font font = new Font("Consolas", 9f))
                            e.Graphics.DrawString(csv.Replace(",", "   "), font, Brushes.Black, e.MarginBounds);
                        e.HasMorePages = false;
                    };
                    using (PrintPreviewDialog pv = new PrintPreviewDialog())
                    {
                        pv.Document = pd;
                        pv.ShowDialog(owner);
                    }
                    break;
            }
        }

        private static string GridToCsv(DataGridView g)
        {
            StringBuilder sb = new StringBuilder();
            bool first = true;
            foreach (DataGridViewColumn col in g.Columns)
            {
                if (!first) sb.Append(','); first = false;
                sb.Append(Esc(col.HeaderText));
            }
            sb.AppendLine();
            foreach (DataGridViewRow row in g.Rows)
            {
                if (row.IsNewRow) continue;
                first = true;
                foreach (DataGridViewCell cell in row.Cells)
                {
                    if (!first) sb.Append(','); first = false;
                    sb.Append(Esc(Convert.ToString(cell.Value)));
                }
                sb.AppendLine();
            }
            return sb.ToString();
        }

        private static string Esc(string s)
        {
            if (s == null) return "";
            if (s.IndexOfAny(new char[] { ',', '"', '\n', '\r' }) >= 0) return "\"" + s.Replace("\"", "\"\"") + "\"";
            return s;
        }

        /* Builds a panel: [classification banner] + grid + [Export | Save | Print | Copy buttons].
           Secret/Top Secret grids get copy/paste protection and a red banner automatically. */
        public static Panel Wrap(Form owner, DataGridView grid, string connStr, int userId, string objectName)
        {
            int cls = GetClassification(connStr, objectName);

            grid.Dock = DockStyle.Fill;
            grid.ReadOnly = true;
            grid.AllowUserToAddRows = false;
            grid.AllowUserToDeleteRows = false;
            grid.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
            grid.SelectionMode = DataGridViewSelectionMode.FullRowSelect;

            Label banner = new Label();
            banner.Dock = DockStyle.Top;
            banner.Height = 26;
            banner.TextAlign = ContentAlignment.MiddleLeft;
            banner.Font = new Font(SystemFonts.DefaultFont, FontStyle.Bold);
            string[] names = { "", "UNCLASSIFIED", "CONFIDENTIAL", "SECRET", "TOP SECRET" };
            banner.Text = "  " + names[Math.Max(1, Math.Min(4, cls))] + " - " + objectName;
            if (cls >= 3)
            {
                banner.BackColor = Color.Firebrick;
                banner.ForeColor = Color.White;
                banner.Text += "  (copy / export / print / save disabled)";
                Protect(grid);
                if (owner != null) ProtectForm(owner);
            }
            else
            {
                banner.BackColor = cls == 2 ? Color.Goldenrod : Color.SeaGreen;
                banner.ForeColor = Color.White;
            }

            FlowLayoutPanel bar = new FlowLayoutPanel();
            bar.Dock = DockStyle.Bottom;
            bar.Height = 38;
            foreach (string label in new string[] { "Export", "Save", "Print", "Copy" })
            {
                Button b = new Button();
                b.Text = label;
                b.Width = 90;
                string action = label.ToUpperInvariant();
                b.Click += delegate { RunAction(owner, grid, connStr, userId, objectName, action); };
                bar.Controls.Add(b);
            }

            Panel p = new Panel();
            p.Dock = DockStyle.Fill;
            p.Controls.Add(grid);
            p.Controls.Add(bar);
            p.Controls.Add(banner);
            grid.BringToFront();
            return p;
        }
    }
}
