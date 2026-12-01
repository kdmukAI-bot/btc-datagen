import com.google.zxing.EncodeHintType;
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel;
import com.google.zxing.qrcode.encoder.Encoder;
import com.google.zxing.qrcode.encoder.QRCode;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.EnumMap;
import java.util.Map;

/**
 * The mask ZXing picks for each line of a file, one digit per line, written to a second
 * file. Run by tools/wasm/qr_masks.py inside a JDK container, against the ZXing release
 * Sparrow ships.
 *
 * The call is Sparrow's (QRDisplayDialog.getQrCode): QRCodeWriter with only the MARGIN
 * hint, so error correction level L. QRCodeWriter hands that to Encoder.encode, which
 * is called directly here because the writer's BitMatrix does not say which mask it
 * used.
 */
public class ZxingMasks {
    public static void main(String[] args) throws Exception {
        Map<EncodeHintType, Object> hints = new EnumMap<>(EncodeHintType.class);
        hints.put(EncodeHintType.MARGIN, "2");
        StringBuilder out = new StringBuilder();
        for (String line : Files.readAllLines(Paths.get(args[0]))) {
            QRCode qr = Encoder.encode(line, ErrorCorrectionLevel.L, hints);
            out.append(qr.getMaskPattern()).append('\n');
        }
        Files.writeString(Paths.get(args[1]), out.toString());
    }
}
