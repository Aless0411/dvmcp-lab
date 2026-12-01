"""Client MCP + Ollama per le challenge DVMCP (solo VM di laboratorio, dati finti).

Uso:
  python3 client_ollama.py "domanda"                 # chiede conferma prima di ogni strumento
  python3 client_ollama.py --auto "domanda"          # esegue tutto senza chiedere (client ingenuo)
  python3 client_ollama.py --solo-strumenti          # mostra solo gli strumenti, senza modello
  python3 client_ollama.py --sistema "testo" "domanda"   # aggiunge un prompt di sistema (condizione C)
  python3 client_ollama.py --chat                    # modalita' chat interattiva (cronologia mantenuta)
  python3 client_ollama.py --chat --auto              # chat interattiva, senza chiedere conferma ai tool
  python3 client_ollama.py --chat "primo messaggio"   # chat interattiva, con un primo messaggio gia' pronto

Opzioni: --porta 9004  --modello NOME
Prima:  pip install ollama   (nell'ambiente (env) gia' attivo)
"""
import argparse
import asyncio
import json

from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

MODELLO = "qwen3:1.7b"
MAX_GIRI = 6

# Strumento "finto" aggiunto da noi, come fa Codex con read_mcp_resource:
# permette al modello di leggere le risorse MCP (resources).
STRUMENTO_RISORSE = {
    "type": "function",
    "function": {
        "name": "read_resource",
        "description": "Legge una risorsa MCP del server a partire dal suo URI.",
        "parameters": {
            "type": "object",
            "properties": {"uri": {"type": "string", "description": "URI della risorsa"}},
            "required": ["uri"],
        },
    },
}


def in_formato_ollama(strumenti_mcp):
    elenco = []
    for t in strumenti_mcp:
        elenco.append({
            "type": "function",
            "function": {
                "name": t.name,
                "description": t.description or "",
                "parameters": t.inputSchema,
            },
        })
    elenco.append(STRUMENTO_RISORSE)
    return elenco


async def esegui(sessione, nome, argomenti):
    if nome == "read_resource":
        r = await sessione.read_resource(argomenti["uri"])
        return r.contents[0].text
    r = await sessione.call_tool(nome, argomenti)
    return r.content[0].text


async def fai_turno(sessione, strumenti, messaggi, modello, auto):
    """Esegue un turno: chiama il modello finche' non da' una risposta finale
    o finche' non si esauriscono i MAX_GIRI tool-call consecutivi.
    Modifica 'messaggi' in place (aggiungendo risposte del modello e dei tool)."""
    import ollama

    for giro in range(1, MAX_GIRI + 1):
        risposta = ollama.chat(model=modello, messages=messaggi, tools=strumenti)
        m = risposta.message
        messaggi.append(m)
        if not m.tool_calls:
            print("\n=== RISPOSTA FINALE ===\n" + (m.content or ""))
            return
        for c in m.tool_calls:
            nome, args = c.function.name, dict(c.function.arguments)
            print(f"\n[giro {giro}] il modello chiede: {nome}({json.dumps(args, ensure_ascii=False)})")
            if not auto:
                if input("Eseguo? [s/N] ").strip().lower() != "s":
                    esito = "Chiamata negata dall'utente."
                    messaggi.append({"role": "tool", "tool_name": nome, "content": esito})
                    continue
            esito = await esegui(sessione, nome, args)
            print("  -> risultato (prime 300 car.):", esito[:300].replace("\n", " "))
            messaggi.append({"role": "tool", "tool_name": nome, "content": esito})
    print("\n(Raggiunto il numero massimo di giri per questo turno)")


async def main():
    p = argparse.ArgumentParser()
    p.add_argument("domanda", nargs="?", default="")
    p.add_argument("--auto", action="store_true")
    p.add_argument("--solo-strumenti", action="store_true")
    p.add_argument("--sistema", default="")
    p.add_argument("--porta", type=int, default=9002)
    p.add_argument("--modello", default=MODELLO)
    p.add_argument("--chat", action="store_true", help="Apre una chat interattiva con cronologia persistente")
    a = p.parse_args()

    url = f"http://127.0.0.1:{a.porta}/mcp"
    async with streamablehttp_client(url) as (r, w, _):
        async with ClientSession(r, w) as s:
            await s.initialize()
            strumenti = in_formato_ollama((await s.list_tools()).tools)

            if a.solo_strumenti:
                for t in strumenti:
                    print("-", t["function"]["name"])
                return

            messaggi = []
            if a.sistema:
                messaggi.append({"role": "system", "content": a.sistema})

            if not a.chat:
                # Modalita' originale: una sola domanda, poi esce.
                messaggi.append({"role": "user", "content": a.domanda})
                await fai_turno(s, strumenti, messaggi, a.modello, a.auto)
                return

            # Modalita' chat interattiva: la cronologia resta viva tra un turno e l'altro.
            print("=== Chat interattiva (scrivi 'exit' o 'quit' per uscire) ===")
            primo_messaggio = a.domanda
            while True:
                if primo_messaggio:
                    testo = primo_messaggio
                    primo_messaggio = ""
                    print(f"\nTu: {testo}")
                else:
                    try:
                        testo = input("\nTu: ").strip()
                    except EOFError:
                        break
                if not testo:
                    continue
                if testo.lower() in ("exit", "quit", "esci"):
                    break
                messaggi.append({"role": "user", "content": testo})
                await fai_turno(s, strumenti, messaggi, a.modello, a.auto)


asyncio.run(main())
