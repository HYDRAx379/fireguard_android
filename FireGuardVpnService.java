package com.hydra.fireguard;

import android.content.Intent;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;

/**
 * A local, DNS-only VPN. The phone's DNS server becomes a private address (10.77.0.1) that is routed into this app;
 * every DNS query is raced across the chosen resolvers and answered from here. All other traffic is untouched:
 * it is not tunnelled, not encrypted, and the phone's IP address does not change.
 */
public class FireGuardVpnService extends VpnService {

    public static final String ACTION_STOP = "com.hydra.fireguard.STOP_VPN";
    public static final String EXTRA_DNS = "dns";

    private static final String FAKE_DNS = "10.77.0.1";
    private static final String CLIENT_ADDRESS = "10.77.0.2";

    public interface Listener {
        void onVpnState(boolean running);
    }

    private static volatile boolean running = false;
    private static volatile Listener listener = null;

    public static boolean isRunning() {
        return running;
    }

    public static void setListener(Listener l) {
        listener = l;
    }

    private static void publish(boolean on) {
        running = on;
        Listener l = listener;
        if (l != null) {
            l.onVpnState(on);
        }
    }

    private ParcelFileDescriptor tun;
    private Thread loop;
    private ExecutorService workers;
    private DnsForwarder forwarder;
    private volatile boolean stopping;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            teardown();
            stopSelf();
            return START_NOT_STICKY;
        }
        String[] dns = intent == null ? null : intent.getStringArrayExtra(EXTRA_DNS);
        if (dns == null || dns.length == 0 || !startVpn(dns)) {
            teardown();
            stopSelf();
        }
        return START_NOT_STICKY;
    }

    private synchronized boolean startVpn(String[] dns) {
        teardown();   // start clean if it was already running

        List<InetAddress> upstreams = new ArrayList<>();
        for (String d : dns) {
            if (d != null && d.matches("\\d{1,3}(\\.\\d{1,3}){3}")) {
                try {
                    upstreams.add(InetAddress.getByName(d));
                } catch (Exception ignored) {
                }
            }
        }
        if (upstreams.isEmpty()) {
            return false;
        }

        try {
            Builder builder = new Builder();
            builder.setSession("FireGuard DNS");
            builder.addAddress(CLIENT_ADDRESS, 32);
            builder.addDnsServer(FAKE_DNS);
            builder.addRoute(FAKE_DNS, 32);          // only DNS goes through us
            builder.setMtu(1500);
            builder.setBlocking(true);
            try {
                builder.addDisallowedApplication(getPackageName());   // the app itself keeps using the normal network
            } catch (Exception ignored) {
            }
            tun = builder.establish();
        } catch (Exception e) {
            return false;
        }
        if (tun == null) {
            return false;
        }

        forwarder = new DnsForwarder(upstreams, new DnsForwarder.SocketProtector() {
            @Override
            public void protect(DatagramSocket socket) {
                FireGuardVpnService.this.protect(socket);
            }
        });
        workers = Executors.newFixedThreadPool(8);
        stopping = false;

        final FileInputStream in = new FileInputStream(tun.getFileDescriptor());
        final FileOutputStream out = new FileOutputStream(tun.getFileDescriptor());
        loop = new Thread(new Runnable() {
            @Override
            public void run() {
                pump(in, out);
            }
        }, "fireguard-dns");
        loop.setDaemon(true);
        loop.start();
        publish(true);
        return true;
    }

    private void pump(FileInputStream in, final FileOutputStream out) {
        byte[] buf = new byte[32767];
        final DnsForwarder fwd = forwarder;
        final ExecutorService pool = workers;
        while (!stopping) {
            int n;
            try {
                n = in.read(buf);
            } catch (IOException e) {
                break;
            }
            if (n < 0) {
                break;
            }
            if (n == 0) {
                continue;
            }
            final byte[] pkt = Arrays.copyOf(buf, n);
            try {
                pool.execute(new Runnable() {
                    @Override
                    public void run() {
                        byte[] reply = fwd.handlePacket(pkt, pkt.length);
                        if (reply != null) {
                            try {
                                synchronized (out) {
                                    out.write(reply);
                                }
                            } catch (IOException ignored) {
                            }
                        }
                    }
                });
            } catch (RejectedExecutionException e) {
                break;
            }
        }
        if (!stopping) {
            publish(false);   // the system closed the tunnel (for example another VPN took over)
        }
    }

    private synchronized void teardown() {
        stopping = true;
        if (loop != null) {
            loop.interrupt();
            loop = null;
        }
        if (tun != null) {
            try {
                tun.close();
            } catch (IOException ignored) {
            }
            tun = null;
        }
        if (workers != null) {
            workers.shutdownNow();
            workers = null;
        }
        if (forwarder != null) {
            forwarder.shutdown();
            forwarder = null;
        }
        publish(false);
    }

    @Override
    public void onRevoke() {
        teardown();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        teardown();
        super.onDestroy();
    }
}
