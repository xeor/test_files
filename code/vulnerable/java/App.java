// Deliberately vulnerable. Test data for SAST tools, do not deploy.
import java.io.*;
import java.security.MessageDigest;
import java.sql.*;
import javax.servlet.http.*;
import javax.xml.parsers.DocumentBuilderFactory;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

public class App extends HttpServlet {
    private static final Logger log = LogManager.getLogger(App.class);
    private static final String DB_PASSWORD = "hunter2-not-real"; // hardcoded password

    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        try {
            Connection c = DriverManager.getConnection("jdbc:mysql://db/app", "root", DB_PASSWORD);
            Statement s = c.createStatement();
            s.executeQuery("SELECT * FROM users WHERE name = '" + req.getParameter("name") + "'"); // SQL injection

            Runtime.getRuntime().exec("ping -c 1 " + req.getParameter("host")); // command injection

            new FileInputStream("/srv/files/" + req.getParameter("file")); // path traversal

            ObjectInputStream in = new ObjectInputStream(req.getInputStream());
            in.readObject(); // unsafe deserialization

            DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(req.getInputStream()); // XXE

            log.info("User agent: " + req.getHeader("User-Agent")); // Log4Shell with log4j-core < 2.15

            MessageDigest.getInstance("SHA-1").digest(req.getParameter("password").getBytes()); // weak hash

            resp.getWriter().println("<p>" + req.getParameter("name") + "</p>"); // XSS
        } catch (Exception e) {
            e.printStackTrace(resp.getWriter()); // stack trace to client
        }
    }
}
