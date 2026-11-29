// Fixture: clean Java — the scanner must report ZERO findings here.
import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.Scanner;
import javax.crypto.Cipher;
import javax.servlet.http.HttpServletRequest;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import org.springframework.web.bind.annotation.RequestParam;

public class CleanApp {

    private static final String API_KEY = System.getenv("API_KEY");

    public void getUser(HttpServletRequest request, Connection conn) throws Exception {
        String id = request.getParameter("id"); // tainted but safely parameterized
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
        ps.setString(1, id);
        ResultSet rs = ps.executeQuery(); // no-arg execute: safe
    }

    public String greet(@RequestParam String name) {
        return "Hello, " + name; // tainted but never reaches a sink
    }

    public void readIt() throws Exception {
        Scanner scanner = new Scanner(System.in);
        String line = scanner.nextLine(); // tainted but only printed
        System.out.println(line);
        BufferedReader reader = new BufferedReader(new InputStreamReader(System.in));
        String name = reader.readLine(); // tainted but unused
    }

    public void runIt() throws Exception {
        Runtime.getRuntime().exec("ls -la"); // literal command: safe
        new ProcessBuilder("/usr/bin/ls", "-la").start(); // literal args: safe
    }

    public void hashIt(String password) throws Exception {
        byte[] hash = MessageDigest.getInstance("SHA-256").digest(password.getBytes()); // strong hash
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding"); // strong cipher
    }

    public void parseXml(InputStream in) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true); // hardened
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        factory.setExpandEntityReferences(false);
        DocumentBuilder builder = factory.newDocumentBuilder();
        builder.parse(in);
    }
}
