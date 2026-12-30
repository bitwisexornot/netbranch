-- zones.sql|/usr/local/share/netbranch/dns/zones.sql|rev 4.0.0
-- Preview of a subset of the generated inputs. No inserts or updates.
SELECT * FROM (VALUES
('wave.lan','wave.lan','SOA','ns0.wave.lan hostmaster.wave.lan 1 3600 600 604800 60'),
('wave.lan','wave.lan','NS','ns0.wave.lan'),
('wave.lan','wave.lan','NS','ns1.wave.lan'),
('wave.lan','42.wave.lan','NS','ns0.wave.lan'),
('42.wave.lan','42.wave.lan','NS','ns1.wave.lan'),
('16.172.in-addr.arpa','42.16.172.in-addr.arpa','NS','ns0.wave.lan'),
('wave.lan','ns0.wave.lan','A','172.16.0.254'),
('wave.lan','ns1.wave.lan','A','172.16.1.254')
) AS desired(zone,owner,rr,answer);
