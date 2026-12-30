-- zones.sql|/usr/local/share/netbranch/dns/zones.sql|rev 4.0.0
-- Preview of a subset of the generated inputs. No inserts or updates.
SELECT * FROM (VALUES
('wave.lan','wave.lan','SOA','0.ns.wave.lan hostmaster.wave.lan 1 3600 600 604800 60'),
('wave.lan','wave.lan','NS','0.ns.wave.lan'),
('wave.lan','wave.lan','NS','1.ns.wave.lan'),
('wave.lan','dhcp42.wave.lan','NS','0.ns.wave.lan'),
('dhcp42.wave.lan','dhcp42.wave.lan','NS','1.ns.wave.lan'),
('16.172.in-addr.arpa','42.16.172.in-addr.arpa','NS','0.ns.wave.lan'),
('wave.lan','0.ns.wave.lan','A','172.16.0.254'),
('wave.lan','1.ns.wave.lan','A','172.16.1.254'),
('wave.lan','0.gateway.wave.lan','A','172.16.0.254'),
('wave.lan','0.powerdns.wave.lan','CNAME','0.gateway.wave.lan'),
('wave.lan','0.resolver.wave.lan','A','172.16.0.253'),
('wave.lan','0.unbound.wave.lan','CNAME','0.resolver.wave.lan'),
('wave.lan','0.postgresql.wave.lan','A','172.16.0.252'),
('wave.lan','42.gateway.wave.lan','A','172.16.42.254'),
('wave.lan','42.resolver.wave.lan','A','172.16.42.253'),
('wave.lan','42.unbound.wave.lan','CNAME','42.resolver.wave.lan'),
('wave.lan','42.postgresql.wave.lan','A','172.16.42.252'),
('wave.lan','42.portal-cli.wave.lan','A','172.16.42.21'),
('42.16.172.in-addr.arpa','252.42.16.172.in-addr.arpa','PTR','42.postgresql.wave.lan')
) AS desired(zone,owner,rr,answer);
