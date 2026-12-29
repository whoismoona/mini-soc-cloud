#!/usr/bin/env python3
"""Mini-SOC - Riposte : desactiver une cle d'acces IAM compromise.
Usage : python3 disable_key.py <utilisateur> <id_cle>
Fonctionne sur LocalStack (via AWS_ENDPOINT_URL) comme sur un vrai AWS.
La cle est rendue INACTIVE (reversible), pas supprimee : on garde la preuve.
"""
import os, sys, boto3

def desactiver_cle(utilisateur, cle):
    endpoint = os.environ.get("AWS_ENDPOINT_URL")  # LocalStack si defini
    iam = boto3.client("iam", endpoint_url=endpoint)
    iam.update_access_key(UserName=utilisateur, AccessKeyId=cle, Status="Inactive")
    print(f"[OK] Cle {cle[:8]}... de '{utilisateur}' desactivee (Inactive).")

if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Usage : python3 disable_key.py <utilisateur> <id_cle>"); sys.exit(1)
    desactiver_cle(sys.argv[1], sys.argv[2])
