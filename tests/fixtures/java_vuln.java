// Fixture: vulnerable Java (intentionally insecure — scanner must flag)
import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.ObjectInputStream;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.Scanner;
import javax.crypto.Cipher;
import javax.servlet.http.HttpServletRequest;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.SAXParserFactory;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;

public class VulnApp {

    private static final String API_KEY = "sk-live-abcdef1234567890"; // SEC001
    private static final String DB_PASSWORD = "hunter2hunter2"; // SEC002

    public void getUser(HttpServletRequest request, Statement stmt,
                        Connection conn) throws Exception {
        String id = request.getParameter("id"); // tainted
        ResultSet rs = stmt.executeQuery("SELECT * FROM users WHERE id = '" + id + "'"); // SQLI005 concat
        String q = "SELECT * FROM t WHERE name = '" + id + "'";
        stmt.executeQuery(q); // SQLI005 via formatted var
        String q2 = String.format("SELECT * FROM users WHERE id = '%s'", id);
        stmt.executeQuery(q2); // SQLI005 via String.format
        stmt.executeQuery(id); // SQLI005 tainted var, no placeholder
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = '" + id + "'"); // SQLI005
        String header = request.getHeader("X-User"); // tainted
        stmt.executeQuery("SELECT * FROM t WHERE h = '" + header + "'"); // SQLI005
    }

    public void getUserReq(HttpServletRequest req, Statement stmt) throws Exception {
        String id = req.getParameter("id"); // tainted via req receiver
        stmt.executeQuery("SELECT * FROM t WHERE id = '" + id + "'"); // SQLI005
    }

    public void greet(@RequestParam String name, Statement stmt) throws Exception {
        String q = "SELECT * FROM users WHERE name = '" + name + "'";
        stmt.executeQuery(q); // SQLI005: Spring @RequestParam flows into query
    }

    public void readIt(BufferedReader reader, Statement stmt) throws Exception {
        String name = reader.readLine(); // tainted
        stmt.executeQuery("SELECT * FROM t WHERE name = '" + name + "'"); // SQLI005
    }

    public void runShell(String userCmd) throws Exception {
        Runtime.getRuntime().exec("sh -c " + userCmd); // CMD005 shell via concat
        Runtime.getRuntime().exec(userCmd); // CMD005 dynamic command
    }

    public void runIt(@PathVariable String cmd) throws Exception {
        Runtime.getRuntime().exec(cmd); // CMD005 tainted arg
        new ProcessBuilder("sh", "-c", cmd); // CMD005 shell + tainted arg
        new ProcessBuilder("/bin/sh", "-c", cmd); // CMD005 /bin/sh shell
    }

    public void readConsole(Statement stmt) throws Exception {
        Scanner scanner = new Scanner(System.in);
        String line = scanner.nextLine(); // tainted
        stmt.executeQuery("SELECT * FROM t WHERE line = '" + line + "'"); // SQLI005
    }

    public void loadIt(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        Object obj = ois.readObject(); // DESER001
    }

    public void parseXml(InputStream in) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance(); // XXE001
        DocumentBuilder builder = factory.newDocumentBuilder();
        builder.parse(in);
        SAXParserFactory sf = SAXParserFactory.newInstance(); // XXE001
        sf.newSAXParser().parse(in, new org.xml.sax.helpers.DefaultHandler());
    }

    public void hashIt(String password) throws Exception {
        byte[] md5 = MessageDigest.getInstance("MD5").digest(password.getBytes()); // CRY001
        byte[] sha1 = MessageDigest.getInstance("SHA-1").digest(password.getBytes()); // CRY002
        Cipher cipher = Cipher.getInstance("DES"); // CRY003
        Cipher c2 = Cipher.getInstance("des"); // CRY003 lowercase algorithm
    }
}
