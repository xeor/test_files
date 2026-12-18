function FindProxyForURL(url, host) {
  if (isPlainHostName(host) || dnsDomainIs(host, ".test-files.example")) return "DIRECT";
  if (isInNet(dnsResolve(host), "10.0.0.0", "255.0.0.0")) return "DIRECT";
  if (shExpMatch(url, "http://*")) return "PROXY proxy.test-files.example:3128; DIRECT";
  return "HTTPS proxy.test-files.example:443; SOCKS5 socks.test-files.example:1080";
}
