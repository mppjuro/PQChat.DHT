package org.pqchat.dht.test;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;

/** Private handoff for emulator-only invitations. Uses only framework APIs in the test APK. */
public final class PairingReceiver extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        File tmp = new File(getFilesDir(), "pairing.tmp");
        try {
            Intent intent = getIntent();
            Uri uri = intent.getParcelableExtra(Intent.EXTRA_STREAM);
            if (!Intent.ACTION_SEND.equals(intent.getAction()) || uri == null
                    || !"content".equals(uri.getScheme())
                    || !"org.pqchat.dht.fileprovider".equals(uri.getAuthority())) return;
            try (InputStream input = getContentResolver().openInputStream(uri);
                 FileOutputStream output = new FileOutputStream(tmp)) {
                if (input == null) return;
                byte[] buffer = new byte[8192];
                int total = 0;
                for (int n; (n = input.read(buffer)) != -1;) {
                    total += n;
                    if (total > 1048576) return;
                    output.write(buffer, 0, n);
                }
            }
            if (!tmp.renameTo(new File(getFilesDir(), "pairing.png"))) {
                throw new IOException("Cannot stage invitation");
            }
        } catch (IOException | SecurityException error) {
            setResult(RESULT_CANCELED);
        } finally {
            tmp.delete();
            finish();
        }
    }
}
