package com.hydra.fireguard;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

/**
 * DNS forwarding for packets read from a VPN tun interface. Pure Java (no Android classes) so it can be tested anywhere.
 * - answers IPv4/UDP port-53 packets only
 * - sends each query to ALL upstream resolvers at once and returns the first valid answer (fastest wins)
 * - caches good answers for their DNS TTL (5 s .. 5 min)
 */
public class DnsForwarder {

    public interface SocketProtector {
        void protect(DatagramSocket socket);
    }

    private static final int MAX_UDP_PAYLOAD = 1472;       // 1500 MTU - 20 IP - 8 UDP
    private static final long MIN_TTL_MS = 5000;
    private static final long MAX_TTL_MS = 300000;
    private static final long DEFAULT_TTL_MS = 30000;
    private static final int CACHE_SIZE = 512;

    private static final class CacheEntry {
        final byte[] response;
        final long expiresAt;

        CacheEntry(byte[] response, long expiresAt) {
            this.response = response;
            this.expiresAt = expiresAt;
        }
    }

    private final List<InetAddress> upstreams;
    private final int upstreamPort;
    private final int timeoutMs;
    private final SocketProtector protector;
    private final LongSupplier clock;
    private final ExecutorService raceExecutor;
    private final Map<String, CacheEntry> cache;

    public DnsForwarder(List<InetAddress> upstreams, SocketProtector protector) {
        this(upstreams, 53, 2000, protector, System::currentTimeMillis);
    }

    public DnsForwarder(List<InetAddress> upstreams, int upstreamPort, int timeoutMs,
                        SocketProtector protector, LongSupplier clock) {
        this.upstreams = new ArrayList<>(upstreams);
        this.upstreamPort = upstreamPort;
        this.timeoutMs = timeoutMs;
        this.protector = protector;
        this.clock = clock;
        this.raceExecutor = Executors.newCachedThreadPool(new ThreadFactory() {
            @Override
            public Thread newThread(Runnable r) {
                Thread t = new Thread(r, "dns-race");
                t.setDaemon(true);
                return t;
            }
        });
        this.cache = Collections.synchronizedMap(new LinkedHashMap<String, CacheEntry>(256, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, CacheEntry> eldest) {
                return size() > CACHE_SIZE;
            }
        });
    }

    public void shutdown() {
        raceExecutor.shutdownNow();
        cache.clear();
    }

    public int cacheSize() {
        return cache.size();
    }

    // ------------------------------------------------------------------ packets

    /** Takes one raw IP packet from the tun. Returns the reply packet to write back, or null if it is not a DNS query for us. */
    public byte[] handlePacket(byte[] pkt, int len) {
        if (len < 28 || len > pkt.length) return null;
        if (((pkt[0] >> 4) & 0xF) != 4) return null;                  // IPv4 only
        int ihl = (pkt[0] & 0xF) * 4;
        if (ihl < 20 || len < ihl + 8) return null;
        if ((pkt[9] & 0xFF) != 17) return null;                         // UDP only
        if ((pkt[6] & 0x3F) != 0 || pkt[7] != 0) return null;          // fragments are not handled
        int total = u16(pkt, 2);
        if (total < ihl + 8 || total > len) return null;
        int srcPort = u16(pkt, ihl);
        int dstPort = u16(pkt, ihl + 2);
        if (dstPort != 53) return null;
        int udpLen = u16(pkt, ihl + 4);
        if (udpLen < 8 + 12 || ihl + udpLen > total) return null;       // must hold at least a DNS header

        byte[] query = Arrays.copyOfRange(pkt, ihl + 8, ihl + udpLen);
        if ((query[2] & 0x80) != 0) return null;                        // a response, not a query
        byte[] answer = resolve(query);
        if (answer == null) answer = servfail(query);
        if (answer == null) return null;
        if (answer.length > MAX_UDP_PAYLOAD) {
            int qEnd = questionEnd(answer);
            answer = makeTruncated(answer, qEnd > 0 ? qEnd : 12);
        }
        return buildReply(pkt, ihl, srcPort, dstPort, answer);
    }

    private static byte[] buildReply(byte[] orig, int ihl, int origSrcPort, int origDstPort, byte[] payload) {
        int total = 20 + 8 + payload.length;
        byte[] out = new byte[total];
        out[0] = 0x45;
        put16(out, 2, total);
        out[6] = 0x40;                                                  // don't fragment
        out[8] = 64;                                                    // TTL
        out[9] = 17;
        System.arraycopy(orig, 16, out, 12, 4);                         // new source = old destination
        System.arraycopy(orig, 12, out, 16, 4);                         // new destination = old source
        put16(out, 10, checksum(out, 0, 20));
        put16(out, 20, origDstPort);
        put16(out, 22, origSrcPort);
        put16(out, 24, 8 + payload.length);                             // UDP checksum 0 = none (allowed over IPv4)
        System.arraycopy(payload, 0, out, 28, payload.length);
        return out;
    }

    // ------------------------------------------------------------------ resolving

    /** Resolves a raw DNS query. Returns the raw DNS response, or null if nobody answered in time. */
    byte[] resolve(byte[] query) {
        if (query.length < 12 || upstreams.isEmpty()) return null;
        int qEnd = questionEnd(query);
        String key = null;
        if (qEnd > 0 && (query[2] & 0xF8) == 0) {                       // plain query: QR=0, opcode 0
            key = new String(query, 12, qEnd - 12, StandardCharsets.ISO_8859_1);
            CacheEntry hit = cache.get(key);
            if (hit != null) {
                if (hit.expiresAt > clock.getAsLong()) {
                    byte[] r = hit.response.clone();
                    r[0] = query[0];
                    r[1] = query[1];
                    return r;
                }
                cache.remove(key);
            }
        }
        List<Callable<byte[]>> tasks = new ArrayList<>();
        for (final InetAddress up : upstreams) {
            tasks.add(new Callable<byte[]>() {
                @Override
                public byte[] call() throws Exception {
                    return exchange(up, query);
                }
            });
        }
        byte[] resp;
        try {
            resp = raceExecutor.invokeAny(tasks, timeoutMs + 300L, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        } catch (Exception e) {
            return null;
        }
        if (key != null) maybeCache(key, resp);
        return resp;
    }

    private byte[] exchange(InetAddress up, byte[] query) throws Exception {
        DatagramSocket s = new DatagramSocket();
        try {
            protector.protect(s);
            s.setSoTimeout(timeoutMs);
            s.send(new DatagramPacket(query, query.length, up, upstreamPort));
            byte[] buf = new byte[4096];
            long end = System.nanoTime() + timeoutMs * 1000000L;
            while (true) {
                DatagramPacket p = new DatagramPacket(buf, buf.length);
                s.receive(p);
                if (p.getLength() >= 12 && p.getAddress().equals(up)
                        && buf[0] == query[0] && buf[1] == query[1] && (buf[2] & 0x80) != 0) {
                    return Arrays.copyOf(buf, p.getLength());
                }
                long remain = (end - System.nanoTime()) / 1000000L;      // stray packet: keep waiting for the real one
                if (remain <= 0) throw new SocketTimeoutException();
                s.setSoTimeout((int) remain);
            }
        } finally {
            s.close();
        }
    }

    private void maybeCache(String key, byte[] resp) {
        if (resp.length < 12 || resp.length > MAX_UDP_PAYLOAD) return;
        if ((resp[2] & 0x02) != 0) return;                              // truncated
        if ((resp[3] & 0x0F) != 0) return;                              // errors / NXDOMAIN are not cached
        if (u16(resp, 6) == 0) return;                                  // no answers
        int qEnd = questionEnd(resp);
        long ttlSec = qEnd > 0 ? minTtlSeconds(resp, qEnd) : -1;
        long ttlMs;
        if (ttlSec < 0) ttlMs = DEFAULT_TTL_MS;
        else if (ttlSec == 0) return;                                   // TTL 0 means "do not cache"
        else ttlMs = Math.min(Math.max(ttlSec * 1000L, MIN_TTL_MS), MAX_TTL_MS);
        cache.put(key, new CacheEntry(resp.clone(), clock.getAsLong() + ttlMs));
    }

    // ------------------------------------------------------------------ DNS helpers (package-private for tests)

    /** Index just after the first question (name + type + class), or -1 if the message is not a single plain question. */
    static int questionEnd(byte[] dns) {
        if (dns.length < 12 || u16(dns, 4) != 1) return -1;
        int p = 12;
        while (true) {
            if (p >= dns.length) return -1;
            int len = dns[p] & 0xFF;
            if (len == 0) {
                p++;
                break;
            }
            if ((len & 0xC0) != 0) return -1;
            p += 1 + len;
        }
        return p + 4 <= dns.length ? p + 4 : -1;
    }

    /** Smallest TTL among the answer records, or -1 if the records cannot be parsed. */
    static long minTtlSeconds(byte[] r, int qEnd) {
        int an = u16(r, 6);
        if (an == 0) return -1;
        int p = qEnd;
        long min = Long.MAX_VALUE;
        for (int i = 0; i < an; i++) {
            p = skipName(r, p);
            if (p < 0 || p + 10 > r.length) return -1;
            long ttl = ((long) u16(r, p + 4) << 16) | u16(r, p + 6);
            int rdLen = u16(r, p + 8);
            p += 10 + rdLen;
            if (p > r.length) return -1;
            min = Math.min(min, ttl);
        }
        return min;
    }

    private static int skipName(byte[] r, int p) {
        while (true) {
            if (p >= r.length) return -1;
            int len = r[p] & 0xFF;
            if (len == 0) return p + 1;
            if ((len & 0xC0) == 0xC0) return p + 2 <= r.length ? p + 2 : -1;
            if ((len & 0xC0) != 0) return -1;
            p += 1 + len;
        }
    }

    static byte[] servfail(byte[] query) {
        if (query.length < 12) return null;
        int qEnd = questionEnd(query);
        byte[] out = Arrays.copyOf(query, qEnd > 0 ? qEnd : 12);
        out[2] = (byte) (0x80 | (query[2] & 0x01));                     // QR, keep RD
        out[3] = (byte) 0x82;                                           // RA + RCODE 2 (SERVFAIL)
        put16(out, 4, qEnd > 0 ? 1 : 0);
        put16(out, 6, 0);
        put16(out, 8, 0);
        put16(out, 10, 0);
        return out;
    }

    static byte[] makeTruncated(byte[] resp, int qEnd) {
        byte[] out = Arrays.copyOf(resp, qEnd);
        out[2] |= (byte) 0x82;                                          // QR + TC
        put16(out, 6, 0);
        put16(out, 8, 0);
        put16(out, 10, 0);
        return out;
    }

    // ------------------------------------------------------------------ byte helpers

    static int u16(byte[] b, int o) {
        return ((b[o] & 0xFF) << 8) | (b[o + 1] & 0xFF);
    }

    static void put16(byte[] b, int o, int v) {
        b[o] = (byte) (v >> 8);
        b[o + 1] = (byte) v;
    }

    static int checksum(byte[] b, int off, int len) {
        long sum = 0;
        for (int i = off; i + 1 < off + len; i += 2) sum += u16(b, i);
        if (len % 2 == 1) sum += (b[off + len - 1] & 0xFF) << 8;
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (int) (~sum & 0xFFFF);
    }
}
