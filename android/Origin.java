package app.vedax.community;

import java.net.URI;

/** 只信任用户在本机选择的 HTTPS 源站。端口也属于边界。 */
final class Origin {
    private final String origin;

    Origin(String input) {
        URI uri = URI.create(input);
        if (!secure(uri) || uri.getRawQuery() != null || uri.getRawFragment() != null
                || !uri.getRawPath().matches("/?")) {
            throw new IllegalArgumentException("HTTPS origin required");
        }
        origin = canonical(uri);
    }

    private static String canonical(URI uri) {
        return "https://" + (uri.getPort() == 443 ? uri.getHost() : uri.getRawAuthority());
    }

    private static boolean secure(URI uri) {
        return "https".equals(uri.getScheme()) && uri.getHost() != null
                && uri.getRawUserInfo() == null
                && uri.getRawAuthority().matches("[a-z0-9.-]+(:[1-9][0-9]{0,4})?")
                && uri.getPort() <= 65535;
    }

    boolean accepts(String input) {
        try {
            URI uri = URI.create(input);
            return secure(uri) && origin.equals(canonical(uri));
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    @Override public String toString() { return origin; }
}
