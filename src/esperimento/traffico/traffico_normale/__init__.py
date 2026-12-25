"""Profili Locust del traffico normale per OWASP Juice Shop.

Tre profili con pesi da config.env:
- NavigatorUser: sfoglia prodotti, ricerche e pagine pubbliche.
- BuyerUser: registra l'account durante il warmup, poi login, ricerca, carrello e checkout.
- DistractedUser: 404 reali, ricerche vuote e ripetizione di URL gia visitati.

Ogni utente virtuale riceve un IP fisso dal pool unico IP_POOL_CIDR e lo invia in
X-Forwarded-For, cosi Nginx registra l'IP simulato al posto di quello della rete
Docker. Il file `/results/ip_pool_<run>.json` elenca gli IP attivi della run per la
campagna di attacco (formato stabile: run, seed, pool_cidr, ips ordinati).
"""
