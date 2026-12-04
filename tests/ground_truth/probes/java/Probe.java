import java.io.*;
import java.net.InetAddress;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import java.util.regex.Pattern;
import javax.net.ssl.*;

/** Runtime probe for the JVM case. Features: jsse,sha256,bc. Prints one JSON line. */
public class Probe {
    static String q(String s) { return "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"") + "\""; }

    public static void main(String[] a) throws Exception {
        Set<String> f = new HashSet<>(Arrays.asList((a.length > 0 ? a[0] : "jsse,sha256").split(",")));
        List<String> parts = new ArrayList<>();
        parts.add(q("java") + ":{" + q("version") + ":" + q(System.getProperty("java.version")) + "," + q("vendor") + ":" + q(System.getProperty("java.vendor")) + "}");
        if (f.contains("sha256")) {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            StringBuilder sb = new StringBuilder();
            for (byte b : md.digest("ground-truth".getBytes())) sb.append(String.format("%02x", b));
            parts.add(q("sha256") + ":{" + q("hex") + ":" + q(sb.toString()) + "," + q("provider") + ":" + q(md.getProvider().getName()) + "}");
        }
        if (f.contains("jsse")) {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (InputStream in = new FileInputStream("/gt/ks.p12")) { ks.load(in, "changeit".toCharArray()); }
            KeyManagerFactory kmf = KeyManagerFactory.getInstance("SunX509"); kmf.init(ks, "changeit".toCharArray());
            TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX"); tmf.init(ks);
            SSLContext sctx = SSLContext.getInstance("TLS"); sctx.init(kmf.getKeyManagers(), null, null);
            SSLContext cctx = SSLContext.getInstance("TLS"); cctx.init(null, tmf.getTrustManagers(), null);
            SSLServerSocket ss = (SSLServerSocket) sctx.getServerSocketFactory().createServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
            Thread t = new Thread(() -> { try (SSLSocket s = (SSLSocket) ss.accept()) { s.getOutputStream().write(s.getInputStream().readNBytes(4)); } catch (Exception e) { } });
            t.start();
            SSLSocket c = (SSLSocket) cctx.getSocketFactory().createSocket("127.0.0.1", ss.getLocalPort());
            SSLParameters p = c.getSSLParameters(); p.setServerNames(List.of(new SNIHostName("localhost"))); p.setEndpointIdentificationAlgorithm("HTTPS"); c.setSSLParameters(p);
            c.getOutputStream().write("ping".getBytes());
            boolean ok = new String(c.getInputStream().readNBytes(4)).equals("ping");
            parts.add(q("tls_loopback") + ":{" + q("echo_ok") + ":" + ok + "," + q("version") + ":" + q(c.getSession().getProtocol()) + "," + q("cipher") + ":" + q(c.getSession().getCipherSuite()) + "}");
            c.close(); t.join(); ss.close();
        }
        if (f.contains("bc")) {
            Provider bc = (Provider) Class.forName("org.bouncycastle.jce.provider.BouncyCastleProvider").getDeclaredConstructor().newInstance();
            Security.addProvider(bc);
            KeyPair kp = KeyPairGenerator.getInstance("Ed25519", "BC").generateKeyPair();
            Signature sg = Signature.getInstance("Ed25519", "BC"); sg.initSign(kp.getPrivate()); sg.update("ground-truth".getBytes());
            byte[] sig = sg.sign();
            Signature vf = Signature.getInstance("Ed25519", "BC"); vf.initVerify(kp.getPublic()); vf.update("ground-truth".getBytes());
            parts.add(q("bouncycastle") + ":{" + q("version") + ":" + q(String.valueOf(bc.getVersionStr())) + "," + q("ed25519_ok") + ":" + vf.verify(sig) + "," + q("provider") + ":" + q(sg.getProvider().getName()) + "}");
        }
        Pattern rx = Pattern.compile("/lib(ssl|crypto|sodium|gnutls|gcrypt|nettle|hogweed|mbedcrypto|wolfssl)[^/]*\\.so");
        TreeSet<String> mapped = new TreeSet<>();
        for (String l : Files.readAllLines(Path.of("/proc/self/maps"))) {
            String[] x = l.trim().split("\\s+", 6);
            if (x.length == 6 && x[5].startsWith("/") && rx.matcher(x[5]).find()) mapped.add(Path.of(x[5]).toRealPath().toString());
        }
        StringBuilder m = new StringBuilder("[");
        for (String s : mapped) m.append(m.length() > 1 ? "," : "").append(q(s));
        parts.add(q("mapped") + ":" + m + "]");
        System.out.println("{" + String.join(",", parts) + "}");
    }
}
