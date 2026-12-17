/* MEMBER 4 - GUEST SCREEN
   Public (Unclassified) course information only.
   Open it after login:  new GuestForm(connectionString, userId).Show();            */
using System;
using System.Data.SqlClient;
using System.Drawing;
using System.Windows.Forms;

namespace SRMS
{
    public class GuestForm : Form
    {
        private readonly string _cs;
        private readonly int _uid;
        private readonly DataGridView gridCourses = new DataGridView();
        private readonly Label lblStatus = new Label();

        public GuestForm(string connectionString, int userId)
        {
            _cs = connectionString;
            _uid = userId;

            Text = "SRMS - Guest (public course information)";
            Size = new Size(800, 460);
            StartPosition = FormStartPosition.CenterScreen;

            lblStatus.Dock = DockStyle.Bottom;
            lblStatus.Height = 24;
            lblStatus.TextAlign = ContentAlignment.MiddleLeft;

            Controls.Add(FlowGuard.Wrap(this, gridCourses, _cs, _uid, "Course"));
            Controls.Add(lblStatus);
            Load += delegate { LoadCourses(); };
        }

        private void LoadCourses()
        {
            try
            {
                gridCourses.DataSource = FlowGuard.Query(_cs, "dbo.usp_ViewPublicCourseInfo", FlowGuard.P("@CallerUserID", _uid));
                lblStatus.ForeColor = Color.DarkGreen;
                lblStatus.Text = "  Loaded.";
            }
            catch (SqlException ex)
            {
                lblStatus.ForeColor = Color.Firebrick;
                lblStatus.Text = "  " + ex.Message;
            }
        }
    }
}
