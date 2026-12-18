import io.github.oyobbeb.rivet.RivetLaunch;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.HexFormat;

class LaunchSmoke {
    public static void main(String[] args) throws Exception {
        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        var pair = generator.generateKeyPair();
        var point = ((ECPublicKey) pair.getPublic()).getW();
        System.out.printf("04%064x%064x%n", point.getAffineX(), point.getAffineY());
        System.out.flush();
        String hex = args.length > 0 ? args[0] : new BufferedReader(new InputStreamReader(System.in)).readLine();
        if (hex == null || hex.length() != 64) System.exit(2);
        byte[] signature = RivetLaunch.sign("demo.example", "acme", "device-1",
                HexFormat.of().parseHex(hex), pair.getPrivate());
        System.out.println(HexFormat.of().formatHex(signature));
    }
}
