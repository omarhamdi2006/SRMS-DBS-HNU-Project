/* MEMBER 4 - STUDENT SCREEN
   View own profile, own attendance, published grades and K-safe course statistics.
   Open it after login:  new StudentForm(connectionString, userId).Show();          */
using System;
using System.Data;
using System.Data.SqlClient;
using System.Drawing;
using System.Windows.Forms;

namespace SRMS
{
    public class StudentForm : Form
    {
        private readonly string _cs;
        private readonly int _uid;

        private readonly DataGridView gridProfile = new DataGridView();
        private readonly DataGridView gridAttendance = new DataGridView();
        private readonly DataGridView gridGrades = new DataGridView();
        private readonly DataGridView gridStats = new DataGridView();
        private readonly Label lblStatus = new Label();

        public StudentForm(string connectionString, int userId)
        {
            _cs = connectionString;
            _uid = userId;

            Text = "SRMS - Student";
            Size = new Size(900, 560);
            StartPosition = FormStartPosition.CenterScreen;

            TabControl tabs = new TabControl();
            tabs.Dock = DockStyle.Fill;
            tabs.TabPages.Add(MakeTab("My profile", gridProfile, "Student"));
            tabs.TabPages.Add(MakeTab("My attendance", gridAttendance, "Attendance"));
            tabs.TabPages.Add(MakeTab("My published grades", gridGrades, "Grades"));
            tabs.TabPages.Add(MakeTab("Course statistics", gridStats, "Attendance"));

            Button refresh = new Button();
            refresh.Text = "Refresh";
            refresh.Dock = DockStyle.Top;
            refresh.Height = 30;
            refresh.Click += delegate { LoadAll(); };

            lblStatus.Dock = DockStyle.Bottom;
            lblStatus.Height = 24;
            lblStatus.TextAlign = ContentAlignment.MiddleLeft;

            Controls.Add(tabs);
            Controls.Add(refresh);
            Controls.Add(lblStatus);
            tabs.BringToFront();

            Load += delegate { LoadAll(); };
        }

        private TabPage MakeTab(string title, DataGridView grid, string objectName)
        {
            TabPage tp = new TabPage(title);
            tp.Controls.Add(FlowGuard.Wrap(this, grid, _cs, _uid, objectName));
            return tp;
        }

        private void Info(string text, bool error)
        {
            lblStatus.ForeColor = error ? Color.Firebrick : Color.DarkGreen;
            lblStatus.Text = "  " + text;
        }

        private void Fill(DataGridView grid, string proc, params SqlParameter[] p)
        {
            try { grid.DataSource = FlowGuard.Query(_cs, proc, p); }
            catch (SqlException ex) { grid.DataSource = null; Info(ex.Message, true); }
        }

        private void LoadAll()
        {
            Info("Loading...", false);
            Fill(gridProfile, "dbo.usp_ViewOwnProfile", FlowGuard.P("@CallerUserID", _uid));
            Fill(gridAttendance, "dbo.usp_Attendance_Get", FlowGuard.P("@UserID", _uid));
            Fill(gridGrades, "dbo.usp_Student_GetPublishedGrades", FlowGuard.P("@UserID", _uid));
            Fill(gridStats, "dbo.usp_Student_CourseStats", FlowGuard.P("@UserID", _uid));
            if (lblStatus.Text.Trim() == "Loading...") Info("Loaded.", false);
        }
    }
}
