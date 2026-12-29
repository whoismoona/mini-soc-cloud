#!/usr/bin/env python3
"""Convertit un fichier CloudTrail {"Records":[...]} au format Wazuh,
en APLATISSANT chaque evenement (champs texte simples seulement).
Les objets imbriques de CloudTrail provoquent des conflits de type dans
l'indexeur Wazuh (certaines alertes sont rejetees). On ne garde donc que
des champs scalaires, suffisants pour les regles et l'investigation.
Usage : python3 feed_cloudtrail.py <fichier.json>
"""
import json, sys

def g(d, *path):
    for k in path:
        if not isinstance(d, dict):
            return None
        d = d.get(k)
    return d

def main(path):
    doc = json.load(open(path, encoding="utf-8"))
    records = doc.get("Records", [])
    for r in records:
        rp = r.get("requestParameters") or {}
        aws = {
            "source": "cloudtrail",
            "eventName": r.get("eventName"),
            "eventSource": r.get("eventSource"),
            "eventTime": r.get("eventTime"),
            "awsRegion": r.get("awsRegion"),
            "sourceIPAddress": r.get("sourceIPAddress"),
            "eventID": r.get("eventID"),
            "userName": g(r, "userIdentity", "userName"),
            "accessKeyId": g(r, "userIdentity", "accessKeyId"),
            "mfaAuthenticated": g(r, "userIdentity", "sessionContext", "attributes", "mfaAuthenticated"),
        }
        if r.get("errorCode"):       aws["errorCode"] = r["errorCode"]
        mfa = g(r, "additionalEventData", "MFAUsed")
        if mfa is not None:          aws["mfaUsed"] = mfa
        if rp.get("userName"):       aws["targetUserName"] = rp["userName"]
        if rp.get("policyArn"):      aws["policyArn"] = rp["policyArn"]
        if rp.get("bucketName"):     aws["bucketName"] = rp["bucketName"]
        if rp.get("roleName"):       aws["roleName"] = rp["roleName"]
        if rp.get("name"):           aws["trailName"] = rp["name"]
        # on enleve les champs vides
        aws = {k: v for k, v in aws.items() if v is not None}
        sys.stdout.write(json.dumps({"integration": "aws", "aws": aws}, separators=(",", ":")) + "\n")
    sys.stderr.write(f"[OK] {len(records)} evenement(s) convertis (format a plat)\n")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage : python3 feed_cloudtrail.py <fichier_cloudtrail.json>"); sys.exit(1)
    main(sys.argv[1])
