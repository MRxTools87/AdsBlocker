package com.mrx.chromeadblock;

import android.app.*;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import java.io.*;
import java.net.*;
import java.nio.ByteBuffer;
import java.util.*;

public class ChromeDnsVpnService extends VpnService {
    public static final String ACTION_START = "START";
    public static final String ACTION_STOP = "STOP";
    private static final String VPN_DNS = "10.77.0.1";
    private static final String UPSTREAM = "1.1.1.1";
    private volatile boolean running;
    private ParcelFileDescriptor tun;
    private Thread worker;
    private Set<String> blocked = new HashSet<>();

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            stopVpn();
            return START_NOT_STICKY;
        }
        if (!running) startVpn();
        return START_STICKY;
    }

    private void startVpn() {
        try {
            loadDomains();
            Builder b = new Builder().setSession("Chrome AdBlock Ultimate")
                    .addAddress("10.77.0.2", 32)
                    .addDnsServer(VPN_DNS)
                    .addRoute(VPN_DNS, 32)
                    .setMtu(1500);
            b.addAllowedApplication("com.android.chrome");
            tun = b.establish();
            if (tun == null) { stopSelf(); return; }
            createNotification();
            running = true;
            worker = new Thread(this::dnsLoop, "Chrome-DNS-Filter");
            worker.start();
        } catch (Exception e) {
            stopVpn();
        }
    }

    private void loadDomains() throws IOException {
        blocked.clear();
        BufferedReader r = new BufferedReader(new InputStreamReader(getAssets().open("blocked_domains.txt")));
        String line;
        while ((line = r.readLine()) != null) {
            line = line.trim().toLowerCase(Locale.ROOT);
            if (!line.isEmpty() && !line.startsWith("#")) {
                int slash = line.indexOf('/');
                if (slash >= 0) line = line.substring(0, slash);
                if (line.startsWith("*.")) line = line.substring(2);
                if (line.matches("[a-z0-9.-]+") && line.contains(".")) blocked.add(line);
            }
        }
        r.close();
    }

    private void dnsLoop() {
        FileInputStream in = new FileInputStream(tun.getFileDescriptor());
        FileOutputStream out = new FileOutputStream(tun.getFileDescriptor());
        byte[] packet = new byte[32767];
        while (running) {
            try {
                int n = in.read(packet);
                if (n < 28) continue;
                int ihl = (packet[0] & 15) * 4;
                if ((packet[0] >> 4) != 4 || (packet[9] & 255) != 17 || n < ihl + 8) continue;
                int dstPort = u16(packet, ihl + 2);
                if (dstPort != 53) continue;
                int dnsLen = u16(packet, ihl + 4) - 8;
                if (dnsLen < 12 || ihl + 8 + dnsLen > n) continue;
                byte[] query = Arrays.copyOfRange(packet, ihl + 8, ihl + 8 + dnsLen);
                String domain = readQuestionName(query);
                byte[] answer;
                if (isBlocked(domain)) answer = blockedReply(query);
                else answer = forward(query);
                byte[] response = makeUdpResponse(packet, ihl, answer);
                out.write(response);
            } catch (Exception ignored) { }
        }
    }

    private boolean isBlocked(String d) {
        if (d == null) return false;
        d = d.toLowerCase(Locale.ROOT);
        for (String x : blocked) if (d.equals(x) || d.endsWith("." + x)) return true;
        return false;
    }

    private byte[] forward(byte[] query) throws Exception {
        DatagramSocket s = new DatagramSocket();
        try {
            if (!protect(s)) throw new IOException("Cannot protect upstream DNS socket");
            s.setSoTimeout(3500);
            byte[] ip = new byte[4];
            String[] p = UPSTREAM.split("\\.");
            for (int i=0;i<4;i++) ip[i]=(byte)Integer.parseInt(p[i]);
            DatagramPacket q = new DatagramPacket(query, query.length, InetAddress.getByAddress(ip), 53);
            s.send(q);
            byte[] buf = new byte[4096];
            DatagramPacket a = new DatagramPacket(buf, buf.length);
            s.receive(a);
            return Arrays.copyOf(a.getData(), a.getLength());
        } finally { s.close(); }
    }

    private byte[] blockedReply(byte[] q) {
        byte[] a = Arrays.copyOf(q, q.length);
        if (a.length >= 12) {
            a[2] = (byte)0x81; a[3] = (byte)0x83;
            a[6]=0; a[7]=0; a[8]=0; a[9]=0; a[10]=0; a[11]=0;
        }
        return a;
    }

    private String readQuestionName(byte[] q) {
        try {
            int pos=12; StringBuilder s=new StringBuilder();
            while (pos<q.length) {
                int len=q[pos++] & 255;
                if (len==0) break;
                if ((len & 0xC0)!=0 || pos+len>q.length) return null;
                if (s.length()>0) s.append('.');
                s.append(new String(q,pos,len,java.nio.charset.StandardCharsets.US_ASCII));
                pos+=len;
            }
            return s.toString();
        } catch(Exception e) { return null; }
    }

    private byte[] makeUdpResponse(byte[] req, int ihl, byte[] dns) {
        int udpLen=8+dns.length, total=ihl+udpLen;
        byte[] r=new byte[total];
        System.arraycopy(req,0,r,0,ihl);
        for(int i=0;i<4;i++){ r[12+i]=req[16+i]; r[16+i]=req[12+i]; }
        r[2]=(byte)(total>>8); r[3]=(byte)total;
        r[6]=0; r[7]=0; r[8]=64; r[9]=17; r[10]=0; r[11]=0;
        int c=checksum(r,0,ihl); r[10]=(byte)(c>>8); r[11]=(byte)c;
        int src=u16(req,ihl), dst=u16(req,ihl+2);
        put16(r,ihl,dst); put16(r,ihl+2,src); put16(r,ihl+4,udpLen); put16(r,ihl+6,0);
        System.arraycopy(dns,0,r,ihl+8,dns.length);
        return r;
    }

    private int checksum(byte[] b,int off,int len) {
        long sum=0;
        for(int i=off;i<off+len;i+=2) sum+=((b[i]&255)<<8)|(i+1<off+len?(b[i+1]&255):0);
        while((sum>>16)!=0) sum=(sum&0xffff)+(sum>>16);
        return (int)(~sum)&0xffff;
    }
    private int u16(byte[] b,int p){return ((b[p]&255)<<8)|(b[p+1]&255);}
    private void put16(byte[] b,int p,int v){b[p]=(byte)(v>>8);b[p+1]=(byte)v;}

    private void createNotification() {
        String id="chrome_adblock";
        if(Build.VERSION.SDK_INT>=26) {
            NotificationChannel c=new NotificationChannel(id,"Chrome AdBlock",NotificationManager.IMPORTANCE_LOW);
            getSystemService(NotificationManager.class).createNotificationChannel(c);
        }
        Notification n=new Notification.Builder(this,id)
                .setContentTitle("Chrome AdBlock aktif")
                .setContentText("DNS filtering hanya untuk Google Chrome")
                .setSmallIcon(android.R.drawable.ic_secure)
                .build();
        startForeground(1,n);
    }

    private void stopVpn() {
        running=false;
        if(worker!=null) worker.interrupt();
        try { if(tun!=null) tun.close(); } catch(Exception ignored) {}
        tun=null;
        stopForeground(true);
        stopSelf();
    }

    @Override public void onDestroy(){ stopVpn(); super.onDestroy(); }
}
