#!/usr/bin/env bash
# =====================================================================
#  Mini-SOC Cloud - Laboratoire local avec LocalStack (faux AWS)
#
#  LocalStack = AWS sur ta machine. Les attaques sont de VRAIES commandes
#  AWS. Wazuh les detecte via les journaux CloudTrail (que l'on fournit,
#  car CloudTrail est payant chez LocalStack). La riposte Python desactive
#  reellement la cle volee.
#
#  Commandes (dans l'ordre) :
#    ./minisoc-lab.sh check        verifie LocalStack + Wazuh
#    ./minisoc-lab.sh setup        installe les 14 regles dans Wazuh
#    ./minisoc-lab.sh infra        cree l'infra de base (bucket, utilisateurs)
#    ./minisoc-lab.sh attack A1     joue une attaque reelle (A1..A7)
#    ./minisoc-lab.sh attack all    joue toutes les attaques
#    ./minisoc-lab.sh feed          rejoue la chaine CloudTrail du prof (Wazuh detecte)
#    ./minisoc-lab.sh respond       riposte : desactive la cle du compte pirate
#    ./minisoc-lab.sh ssh           vraie force brute SSH contre la VM (A8)
# =====================================================================
set -u
M="$(docker ps --format '{{.Names}}' 2>/dev/null | grep -iE 'wazuh.(manager)' | head -1)"
[ -z "$M" ] && M=wazuh.manager
LOG=/var/ossec/logs/minisoc/cloudtrail.json
HERE="$(cd "$(dirname "$0")" && pwd)"

# --- LocalStack : l'AWS CLI parle a localhost:4566 avec des cles fictives ---
export AWS_ACCESS_KEY_ID=test
export AWS_SECRET_ACCESS_KEY=test
export AWS_DEFAULT_REGION=eu-west-3
export AWS_ENDPOINT_URL=http://localhost:4566
IP_PIRATE=203.0.113.45

a(){ aws --endpoint-url "$AWS_ENDPOINT_URL" "$@"; }   # raccourci

need_ls(){ curl -s "$AWS_ENDPOINT_URL/_localstack/health" >/dev/null 2>&1 || {
  echo "ERREUR: LocalStack n'est pas lance. Fais d'abord :"
  echo '  export LOCALSTACK_AUTH_TOKEN="<ton-token>"'
  echo '  docker run -d --name localstack -p 127.0.0.1:4566:4566 -e LOCALSTACK_AUTH_TOKEN=$LOCALSTACK_AUTH_TOKEN localstack/localstack'
  exit 1; }; }
need_wz(){ docker ps --format '{{.Names}}' | grep -q "^$M$" || {
  echo "ERREUR: le conteneur $M n'est pas demarre (lance Wazuh)."; exit 1; }; }

# emet un evenement CloudTrail vers le journal surveille par Wazuh
# $1 eventName  $2 eventSource  $3 userPirate  $4 requestParameters(JSON)
emit(){
  local ts; ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  printf '{"integration":"aws","aws":{"source":"cloudtrail","eventName":"%s","eventSource":"%s","eventTime":"%s","awsRegion":"eu-west-3","sourceIPAddress":"%s","userIdentity":{"type":"IAMUser","userName":"%s"},"requestParameters":%s}}\n' \
    "$1" "$2" "$ts" "$IP_PIRATE" "$3" "$4" | docker exec -i "$M" bash -c "cat >> $LOG"
  echo "   [CloudTrail] $1 -> Wazuh"
}

case "${1:-}" in
  check)
    echo -n ">> LocalStack : "; curl -s "$AWS_ENDPOINT_URL/_localstack/health" >/dev/null 2>&1 && echo "OK" || echo "ABSENT"
    echo -n ">> Wazuh      : "; [ -n "$M" ] && echo "OK ($M)" || echo "ABSENT"
    echo -n ">> Identite AWS: "; a sts get-caller-identity --query Account --output text 2>/dev/null || echo "?"
    ;;

  setup)
    need_wz
    echo ">> Copie des 16 regles..."; docker cp "$HERE/rules/local_rules.xml" "$M:/var/ossec/etc/rules/local_rules.xml"
    docker exec "$M" chown wazuh:wazuh /var/ossec/etc/rules/local_rules.xml
    docker exec "$M" mkdir -p /var/ossec/logs/minisoc; docker exec "$M" touch "$LOG"
    docker exec "$M" chown -R wazuh:wazuh /var/ossec/logs/minisoc
    docker exec "$M" bash -c 'grep -q "logs/minisoc/cloudtrail.json" /var/ossec/etc/ossec.conf || \
      printf "\n<ossec_config>\n  <localfile>\n    <log_format>json</log_format>\n    <location>%s</location>\n  </localfile>\n</ossec_config>\n" "'"$LOG"'" >> /var/ossec/etc/ossec.conf'
    echo ">> Redemarrage de Wazuh (~30 s)..."; docker exec "$M" /var/ossec/bin/wazuh-control restart >/dev/null
    echo ">> OK. Ouvre https://localhost (Firefox de la VM) > Threat Hunting."
    ;;

  infra)
    need_ls
    echo ">> Bucket de journaux..."; a s3 mb s3://mini-soc-logs 2>/dev/null; a s3 mb s3://mini-soc-data 2>/dev/null
    echo ">> Utilisateurs legitimes..."; for u in alice-dev bob-ops deploy-bot; do a iam create-user --user-name "$u" >/dev/null 2>&1 && echo "   + $u"; done
    echo ">> Role applicatif..."; a iam create-role --role-name app-role --assume-role-policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}' >/dev/null 2>&1 && echo "   + app-role"
    echo ">> Infra prete."
    ;;

  attack)
    need_ls; need_wz
    case "${2:-}" in
      A1)
        echo ">> A1 : compte administrateur cache"
        a iam create-user --user-name backdoor-admin >/dev/null 2>&1; emit CreateUser iam.amazonaws.com attacker '{"userName":"backdoor-admin"}'
        sleep 1
        ARN=$(a iam create-policy --policy-name BackdoorAdmin --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}' --query 'Policy.Arn' --output text 2>/dev/null)
        a iam attach-user-policy --user-name backdoor-admin --policy-arn "${ARN:-arn:aws:iam::000000000000:policy/BackdoorAdmin}" >/dev/null 2>&1
        emit AttachUserPolicy iam.amazonaws.com attacker '{"userName":"backdoor-admin","policyArn":"arn:aws:iam::aws:policy/AdministratorAccess"}'
        sleep 1
        a iam create-access-key --user-name backdoor-admin >/dev/null 2>&1; emit CreateAccessKey iam.amazonaws.com attacker '{"userName":"backdoor-admin"}'
        ;;
      A2) echo ">> A2 : cle ajoutee a un compte existant"
        a iam create-access-key --user-name alice-dev >/dev/null 2>&1; emit CreateAccessKey iam.amazonaws.com attacker '{"userName":"alice-dev"}' ;;
      A3) echo ">> A3 : mot de passe console ajoute"
        a iam create-login-profile --user-name bob-ops --password 'P1rate!2026' >/dev/null 2>&1; emit CreateLoginProfile iam.amazonaws.com attacker '{"userName":"bob-ops"}' ;;
      A4) echo ">> A4 : role ouvert a un compte externe"
        a iam update-assume-role-policy --role-name app-role --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::999999999999:root"},"Action":"sts:AssumeRole"}]}' >/dev/null 2>&1; emit UpdateAssumeRolePolicy iam.amazonaws.com attacker '{"roleName":"app-role"}' ;;
      A5) echo ">> A5 : arret de CloudTrail (CloudTrail absent en gratuit -> evenement simule)"
        emit StopLogging cloudtrail.amazonaws.com attacker '{"name":"mini-soc-trail"}' ;;
      A6) echo ">> A6 : bucket partage avec l'exterieur"
        a s3api put-bucket-policy --bucket mini-soc-data --policy '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::mini-soc-data/*"}]}' >/dev/null 2>&1; emit PutBucketPolicy s3.amazonaws.com attacker '{"bucketName":"mini-soc-data"}' ;;
      A7) echo ">> A7 : lecture d'un secret"
        a secretsmanager create-secret --name prod/db/password --secret-string 'S3cr3t' >/dev/null 2>&1
        a secretsmanager get-secret-value --secret-id prod/db/password >/dev/null 2>&1; emit GetSecretValue secretsmanager.amazonaws.com attacker '{"secretId":"prod/db/password"}' ;;
      all) for x in A1 A2 A3 A4 A5 A6 A7; do "$0" attack "$x"; sleep 1; done ;;
      *) echo "Choix : A1 A2 A3 A4 A5 A6 A7 all" ;;
    esac
    echo ">> Regarde Wazuh > Threat Hunting, filtre rule.groups:minisoc"
    ;;

  reset)
    need_wz
    docker exec "$M" bash -c ": > /var/ossec/logs/minisoc/cloudtrail.json"
    echo ">> Journal vide. Tu peux relancer : ./minisoc-lab.sh feed"
    ;;

  feed)
    need_wz
    F="${2:-$HERE/data/attaque_cloudtrail.json}"
    [ -f "$F" ] || { echo "Fichier introuvable : $F"; exit 1; }
    echo ">> Envoi de la chaine d'attaque CloudTrail a Wazuh..."
    python3 "$HERE/src/feed_cloudtrail.py" "$F" | docker exec -i "$M" bash -c "cat >> $LOG"
    echo ">> Fait. Wazuh > Threat Hunting, filtre : rule.groups:minisoc"
    ;;

  respond)
    need_ls
    echo ">> Etat AVANT :"; a iam list-access-keys --user-name backdoor-admin --query 'AccessKeyMetadata[].{Cle:AccessKeyId,Statut:Status}' --output table
    KEY=$(a iam list-access-keys --user-name backdoor-admin --query 'AccessKeyMetadata[0].AccessKeyId' --output text 2>/dev/null)
    if [ -z "$KEY" ] || [ "$KEY" = "None" ]; then echo "Aucune cle a desactiver. Lance d'abord : ./minisoc-lab.sh attack A1"; exit 0; fi
    echo ">> Riposte :"; python3 "$HERE/response/disable_key.py" backdoor-admin "$KEY"
    echo ">> Etat APRES :"; a iam list-access-keys --user-name backdoor-admin --query 'AccessKeyMetadata[].{Cle:AccessKeyId,Statut:Status}' --output table
    ;;

  ssh)
    echo ">> Vraie force brute SSH contre ta propre VM (A8)."
    sudo apt-get install -y openssh-server hydra >/dev/null 2>&1 || true
    sudo systemctl enable --now ssh >/dev/null 2>&1 || true
    printf 'faux1\nfaux2\nfaux3\nfaux4\nfaux5\nfaux6\nfaux7\nfaux8\nfaux9\nfaux10\n' > /tmp/pw.txt
    hydra -l nexistepas -P /tmp/pw.txt ssh://127.0.0.1 -t 4 -f >/dev/null 2>&1 || true
    echo ">> Termine. Wazuh doit lever la regle 5712/5763 (force brute SSH)."
    ;;

  *) echo "Usage : ./minisoc-lab.sh {check|setup|infra|attack A1..A7|feed|reset|respond|ssh}" ;;
esac
