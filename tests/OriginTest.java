package app.vedax.community;
public final class OriginTest {
    public static void main(String[] args) {
        Origin standard = new Origin("https://service.example.invalid:443");
        if (!standard.accepts("https://service.example.invalid/") ||
                !standard.toString().equals("https://service.example.invalid")) throw new AssertionError();
        Origin site = new Origin("https://service.example.invalid:8443");
        if (!site.accepts(site + "/api/health")) throw new AssertionError();
        for (String s : new String[] {"http://service.example.invalid:8443", "https://service.example.invalid",
                "https://service.example.invalid.evil.invalid:8443", "https://name@service.example.invalid:8443",
                "file:///data/", "javascript:void(0)", "https://service.example.invalid:8443\\@evil.invalid"}) {
            if (site.accepts(s)) throw new AssertionError();
        }
        System.out.println("Android origin guard OK");
    }
}
