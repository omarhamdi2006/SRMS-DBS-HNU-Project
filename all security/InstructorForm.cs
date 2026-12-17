/* MEMBER 3 - INSTRUCTOR SCREEN
   Enter / view grades, view + record attendance, request inference-safe statistics.
   Every action calls a stored procedure from 30_MLS_Inference.sql (role, clearance and
   assignment checks run inside SQL Server; the GUI only displays the result).
   Open it after login:  new InstructorForm(connectionString, userId).Show();

   Secret panels are copy-protected by default; optional stronger protection (Member 4): at start-up
   set  InstructorForm.ProtectSecretPanel = FlowGuard.Protect;                           */
using System;
using System.Data;
using System.Data.SqlClient;
using System.Drawing;
using System.Windows.Forms;

namespace SRMS
{
    public class InstructorForm : Form
    {
        /* Secret panels are protected out of the box (no copy / cut / select-all / print / save keys,
           no right-click menu). Member 4's FlowGuard.Protect is stronger (also blocks screen capture);
           set  InstructorForm.ProtectSecretPanel = FlowGuard.Protect;  at start-up to use it instead. */
        public static Action<Control> ProtectSecretPanel = BasicProtect;

        private static void BasicProtect(Control c)
        {
            DataGridView g = c as DataGridView;
            if (g == null) return;
            g.ClipboardCopyMode = DataGridViewClipboardCopyMode.Disable;
            g.ContextMenuStrip = new ContextMenuStrip();
            g.KeyDown += delegate (object s, KeyEventArgs e)
            {
                if ((e.Control && (e.KeyCode == Keys.C || e.KeyCode == Keys.X || e.KeyCode == Keys.Insert ||
                                   e.KeyCode == Keys.A || e.KeyCode == Keys.P || e.KeyCode == Keys.S)) ||
                    (e.Shift && e.KeyCode == Keys.Delete))
                {
                    e.Handled = true;
                    e.SuppressKeyPress = true;
                    try { Clipboard.Clear(); } catch (Exception) { }
                }
            };
        }

        private readonly string _cs;
        private readonly int _uid;
        private bool _loading;

        private readonly ComboBox cboCourse = new ComboBox();
        private readonly ComboBox cboGradeStudent = new ComboBox();
        private readonly ComboBox cboAttStudent = new ComboBox();
        private readonly NumericUpDown numGrade = new NumericUpDown();
        private readonly DataGridView gridGrades = new DataGridView();
        private readonly DataGridView gridAttendance = new DataGridView();
        private readonly DataGridView gridStats = new DataGridView();
        private readonly Label lblStats = new Label();
        private readonly Label lblStatus = new Label();

        public InstructorForm(string connectionString, int userId)
        {
            _cs = connectionString;
            _uid = userId;

            Text = "SRMS - Instructor (Secret-level access)";
            Size = new Size(960, 640);
            StartPosition = FormStartPosition.CenterScreen;

            // ----- top bar -----
            Panel top = new Panel();
            top.Dock = DockStyle.Top;
            top.Height = 42;
            Label lc = new Label();
            lc.Text = "Course:";
            lc.AutoSize = true;
            lc.Location = new Point(10, 14);
            cboCourse.DropDownStyle = ComboBoxStyle.DropDownList;
            cboCourse.DisplayMember = "CourseName";
            cboCourse.ValueMember = "CourseID";
            cboCourse.Width = 300;
            cboCourse.Location = new Point(65, 10);
            cboCourse.SelectedIndexChanged += delegate { if (!_loading) RefreshAll(); };
            Button bRefresh = new Button();
            bRefresh.Text = "Refresh";
            bRefresh.Location = new Point(380, 9);
            bRefresh.Click += delegate { RefreshAll(); };
            top.Controls.Add(lc);
            top.Controls.Add(cboCourse);
            top.Controls.Add(bRefresh);

            lblStatus.Dock = DockStyle.Bottom;
            lblStatus.Height = 24;
            lblStatus.TextAlign = ContentAlignment.MiddleLeft;

            TabControl tabs = new TabControl();
            tabs.Dock = DockStyle.Fill;
            tabs.TabPages.Add(BuildGradesTab());
            tabs.TabPages.Add(BuildAttendanceTab());
            tabs.TabPages.Add(BuildStatsTab());

            Controls.Add(tabs);
            Controls.Add(top);
            Controls.Add(lblStatus);
            tabs.BringToFront();

            // Grades, attendance and statistics are Secret data
            ProtectSecretPanel(gridGrades);
            ProtectSecretPanel(gridAttendance);
            ProtectSecretPanel(gridStats);

            Load += delegate { LoadCourses(); };
        }

        // ---------------------------------------------------------------- UI builders
        private static void StyleGrid(DataGridView g)
        {
            g.Dock = DockStyle.Fill;
            g.ReadOnly = true;
            g.AllowUserToAddRows = false;
            g.AllowUserToDeleteRows = false;
            g.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
            g.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
            g.MultiSelect = false;
        }

        private static Button Btn(string text, int x, int width, EventHandler click)
        {
            Button b = new Button();
            b.Text = text;
            b.Location = new Point(x, 7);
            b.Width = width;
            b.Click += click;
            return b;
        }

        private static void StyleStudentCombo(ComboBox c, int x)
        {
            c.DropDownStyle = ComboBoxStyle.DropDownList;
            c.DisplayMember = "FullName";
            c.ValueMember = "StudentID";
            c.Width = 220;
            c.Location = new Point(x, 9);
        }

        private TabPage BuildGradesTab()
        {
            TabPage tp = new TabPage("Grades (Secret)");
            StyleGrid(gridGrades);

            Panel bar = new Panel();
            bar.Dock = DockStyle.Bottom;
            bar.Height = 42;
            StyleStudentCombo(cboGradeStudent, 10);
            numGrade.DecimalPlaces = 2;
            numGrade.Minimum = 0;
            numGrade.Maximum = 100;
            numGrade.Width = 80;
            numGrade.Location = new Point(240, 9);
            bar.Controls.Add(cboGradeStudent);
            bar.Controls.Add(numGrade);
            bar.Controls.Add(Btn("Save grade", 330, 95, delegate { SaveGrade(); }));
            bar.Controls.Add(Btn("Publish selected", 435, 120, delegate { Publish(true); }));
            bar.Controls.Add(Btn("Unpublish selected", 565, 130, delegate { Publish(false); }));

            tp.Controls.Add(gridGrades);
            tp.Controls.Add(bar);
            gridGrades.BringToFront();
            return tp;
        }

        private TabPage BuildAttendanceTab()
        {
            TabPage tp = new TabPage("Attendance (Secret)");
            StyleGrid(gridAttendance);

            Panel bar = new Panel();
            bar.Dock = DockStyle.Bottom;
            bar.Height = 42;
            StyleStudentCombo(cboAttStudent, 10);
            bar.Controls.Add(cboAttStudent);
            bar.Controls.Add(Btn("Mark present", 240, 110, delegate { Record(true); }));
            bar.Controls.Add(Btn("Mark absent", 360, 110, delegate { Record(false); }));

            tp.Controls.Add(gridAttendance);
            tp.Controls.Add(bar);
            gridAttendance.BringToFront();
            return tp;
        }

        private TabPage BuildStatsTab()
        {
            TabPage tp = new TabPage("Grade statistics (inference-controlled)");
            StyleGrid(gridStats);

            Panel bar = new Panel();
            bar.Dock = DockStyle.Top;
            bar.Height = 42;
            bar.Controls.Add(Btn("Calculate course statistics", 10, 190, delegate { LoadStats(); }));
            lblStats.AutoSize = true;
            lblStats.Location = new Point(215, 13);
            bar.Controls.Add(lblStats);

            tp.Controls.Add(gridStats);
            tp.Controls.Add(bar);
            gridStats.BringToFront();
            return tp;
        }

        // ---------------------------------------------------------------- helpers
        private int CourseId()
        {
            DataRowView r = cboCourse.SelectedItem as DataRowView;
            return r == null ? -1 : Convert.ToInt32(r["CourseID"]);
        }

        private static int SelectedStudent(ComboBox c)
        {
            DataRowView r = c.SelectedItem as DataRowView;
            return r == null ? -1 : Convert.ToInt32(r["StudentID"]);
        }

        private void Info(string text, bool error)
        {
            lblStatus.ForeColor = error ? Color.Firebrick : Color.DarkGreen;
            lblStatus.Text = "  " + text;
        }

        private DataTable Run(string proc, params SqlParameter[] p)
        {
            using (SqlConnection cn = new SqlConnection(_cs))
            using (SqlCommand cmd = new SqlCommand(proc, cn))
            {
                cmd.CommandType = CommandType.StoredProcedure;
                cmd.Parameters.AddRange(p);
                DataTable dt = new DataTable();
                using (SqlDataAdapter da = new SqlDataAdapter(cmd)) da.Fill(dt);
                return dt;
            }
        }

        private static SqlParameter P(string name, object value)
        {
            return new SqlParameter(name, value);
        }

        // ---------------------------------------------------------------- actions
        private void LoadCourses()
        {
            try
            {
                _loading = true;
                cboCourse.DataSource = Run("dbo.usp_Course_GetAssigned", P("@UserID", _uid));
                _loading = false;
                RefreshAll();
            }
            catch (SqlException ex) { _loading = false; Info(ex.Message, true); }
        }

        private void RefreshAll()
        {
            int course = CourseId();
            if (course < 0) { Info("No assigned courses.", true); return; }
            try
            {
                DataTable roster = Run("dbo.usp_Course_GetRoster", P("@UserID", _uid), P("@CourseID", course));
                cboGradeStudent.DataSource = roster;
                cboAttStudent.DataSource = roster.Copy();
                gridGrades.DataSource = Run("dbo.usp_Instructor_GetGrades", P("@UserID", _uid), P("@CourseID", course));
                gridAttendance.DataSource = Run("dbo.usp_Attendance_Get", P("@UserID", _uid), P("@CourseID", course));
                gridStats.DataSource = null;
                lblStats.Text = "";
                Info("Loaded.", false);
            }
            catch (SqlException ex) { Info(ex.Message, true); }
        }

        private void SaveGrade()
        {
            int student = SelectedStudent(cboGradeStudent);
            if (student < 0) { Info("Select a student first.", true); return; }
            SqlParameter grade = new SqlParameter("@Grade", SqlDbType.Decimal);
            grade.Precision = 5;
            grade.Scale = 2;
            grade.Value = numGrade.Value;
            try
            {
                Run("dbo.usp_Instructor_SaveGrade", P("@UserID", _uid), P("@StudentID", student),
                    P("@CourseID", CourseId()), grade);
                Info("Grade saved (AES encrypted).", false);
                RefreshAll();
            }
            catch (SqlException ex) { Info(ex.Message, true); }
        }

        private void Publish(bool publish)
        {
            if (gridGrades.CurrentRow == null) { Info("Select a grade row first.", true); return; }
            int gradeId = Convert.ToInt32(gridGrades.CurrentRow.Cells["GradeID"].Value);
            try
            {
                Run("dbo.usp_Instructor_PublishGrade", P("@UserID", _uid), P("@GradeID", gradeId), P("@Publish", publish));
                Info(publish ? "Grade published to the student." : "Grade unpublished.", false);
                RefreshAll();
            }
            catch (SqlException ex) { Info(ex.Message, true); }
        }

        private void Record(bool present)
        {
            int student = SelectedStudent(cboAttStudent);
            if (student < 0) { Info("Select a student first.", true); return; }
            try
            {
                Run("dbo.usp_Attendance_Record", P("@UserID", _uid), P("@StudentID", student),
                    P("@CourseID", CourseId()), P("@Status", present));
                Info("Attendance recorded.", false);
                RefreshAll();
            }
            catch (SqlException ex) { Info(ex.Message, true); }
        }

        private void LoadStats()
        {
            try
            {
                gridStats.DataSource = Run("dbo.usp_Stats_CourseGrades", P("@UserID", _uid), P("@CourseID", CourseId()));
                lblStats.ForeColor = Color.DarkGreen;
                lblStats.Text = "Released: group size >= 3 distinct students.";
            }
            catch (SqlException ex)
            {
                gridStats.DataSource = null;
                lblStats.ForeColor = Color.Firebrick;
                lblStats.Text = ex.Message;
            }
        }
    }
}
