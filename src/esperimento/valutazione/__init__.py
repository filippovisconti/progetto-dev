"""Metriche D28: unico package autorizzato a leggere i registri attacchi/richieste.

L'attribuzione non usa prefissi IP: ogni richiesta d'attacco è riconosciuta
dall'User-Agent `cyberai-attack/<run>/<id_episodio>` nel log e/o dalle righe
di `registro_richieste_<run>.csv`. L'IP serve solo a raggruppare gli incidenti
e a verificare il matching per singolo episodio.
"""
