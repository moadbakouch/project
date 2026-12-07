"""Lance SecuBank :  python -m bankapp  [--host 0.0.0.0] [--port 8000]

--host 0.0.0.0 rend l'interface accessible depuis un telephone du meme reseau Wi-Fi
(http://ADRESSE-DU-PC:8000). La passerelle ISO 8583, elle, reste sur 127.0.0.1.
"""
import argparse
import logging

import uvicorn

from bankapp.api import create_app
from bankapp.state import DemoState


def main() -> None:
    parser = argparse.ArgumentParser(description="SecuBank - demonstration SecuMon-IA")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--gateway-port", type=int, default=0,
                        help="port de la passerelle ISO 8583 (0 = port libre automatique)")
    parser.add_argument("--data-dir", default="data/processed/bankapp")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(name)s - %(message)s")
    logging.getLogger("secumon.gateway").setLevel(logging.WARNING)
    print(f"\n  Démo SecuBank  ->  http://{'localhost' if args.host in ('127.0.0.1', '0.0.0.0') else args.host}:{args.port}\n"
          "  Le premier démarrage entraîne les modèles IA de démonstration (environ 10 secondes).\n")
    # loop="asyncio" : la passerelle chiffre la connexion APRES l'avoir acceptee
    # (writer.start_tls), ce que la boucle uvloop ne gere pas correctement cote serveur.
    uvicorn.run(create_app(DemoState(args.data_dir, args.gateway_port)), host=args.host,
                port=args.port, log_level="warning", loop="asyncio")


if __name__ == "__main__":
    main()
