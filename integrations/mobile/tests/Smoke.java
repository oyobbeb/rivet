import io.github.oyobbeb.rivet.Rivet;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

class Smoke {
    public static void main(String[] args) throws Exception {
        byte[] data = Files.readAllBytes(Path.of("artifact.bin"));
        byte[] key = Files.readAllBytes(Path.of("public.bin"));
        byte[] sig = Files.readAllBytes(Path.of("signature.bin"));
        if (!Rivet.verify(data, key, sig)) throw new AssertionError("valid input");
        if (Rivet.verify(null, key, sig) || Rivet.verify(new byte[0], key, sig) ||
            Rivet.verify(data, Arrays.copyOf(key, 31), sig) ||
            Rivet.verify(data, key, Arrays.copyOf(sig, 65))) {
            throw new AssertionError("malformed input");
        }
        data[0] ^= 1;
        if (Rivet.verify(data, key, sig)) throw new AssertionError("altered input");
        System.out.println("Java verification passed");
    }
}
