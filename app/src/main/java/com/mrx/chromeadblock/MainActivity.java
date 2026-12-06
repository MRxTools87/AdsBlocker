package com.mrx.chromeadblock;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;
import android.view.Gravity;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

public class MainActivity extends Activity {
    private static final int VPN_REQUEST = 701;
    private TextView status;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(32, 48, 32, 32);
        layout.setGravity(Gravity.CENTER_HORIZONTAL);
        layout.setBackgroundColor(0xFFF4F7FB);

        TextView title = new TextView(this);
        title.setText("Chrome AdBlock Ultimate");
        title.setTextSize(25);
        title.setTextColor(0xFF14243A);
        title.setGravity(Gravity.CENTER);
        layout.addView(title);

        TextView info = new TextView(this);
        info.setText("\nDNS AdBlock khusus Google Chrome\ncom.android.chrome\n\nAplikasi lain tidak dimasukkan ke VPN.");
        info.setTextSize(16);
        info.setTextColor(0xFF334155);
        info.setGravity(Gravity.CENTER);
        layout.addView(info);

        status = new TextView(this);
        status.setText("\nStatus: tidak aktif");
        status.setTextSize(17);
        status.setGravity(Gravity.CENTER);
        layout.addView(status);

        Button start = new Button(this);
        start.setText("AKTIFKAN");
        start.setOnClickListener(v -> {
            Intent prepare = VpnService.prepare(this);
            if (prepare != null) startActivityForResult(prepare, VPN_REQUEST);
            else startVpn();
        });
        layout.addView(start);

        Button stop = new Button(this);
        stop.setText("MATIKAN");
        stop.setOnClickListener(v -> {
            Intent i = new Intent(this, ChromeDnsVpnService.class);
            i.setAction(ChromeDnsVpnService.ACTION_STOP);
            startService(i);
            status.setText("\nStatus: dimatikan");
        });
        layout.addView(stop);

        TextView note = new TextView(this);
        note.setText("\nCatatan: Chrome Secure DNS/DoH dapat melewati pemfilteran DNS. Untuk hasil maksimal, nonaktifkan 'Gunakan DNS aman' di setelan Chrome.");
        note.setTextSize(13);
        note.setTextColor(0xFF64748B);
        layout.addView(note);
        setContentView(layout);
    }

    private void startVpn() {
        Intent i = new Intent(this, ChromeDnsVpnService.class);
        i.setAction(ChromeDnsVpnService.ACTION_START);
        startForegroundService(i);
        status.setText("\nStatus: meminta perlindungan Chrome");
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == VPN_REQUEST && result == RESULT_OK) startVpn();
    }
}
