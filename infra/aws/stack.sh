#!/bin/bash
# The `sentrara` CloudFormation stack (infra/aws/sentrara.yaml), from this Mac
# with the `sentrara` AWS profile:
#
#   infra/aws/stack.sh import   once: adopts the existing resources, changes none
#   infra/aws/stack.sh update   a change set from the template; shown, then applied
#                               only if it replaces and removes nothing
#   infra/aws/stack.sh drift    drift on every stack resource, and the budget,
#                               which lives outside the stack, against its spec
set -euo pipefail

export AWS_PROFILE=${AWS_PROFILE:-sentrara} AWS_REGION=${AWS_REGION:-ap-south-2}
STACK=sentrara
HERE=$(cd "$(dirname "$0")" && pwd)
TEMPLATE=$HERE/sentrara.yaml

die() {
  echo "stack.sh: $*" >&2
  exit 1
}

account() { aws sts get-caller-identity --query Account --output text; }

parameters() {
  jq -nc --arg u "$(base64 < "$HERE/user-data.sh" | tr -d '\n')" \
    '[{ParameterKey: "UserDataBase64", ParameterValue: $u}]'
}

# Waits for a change set and prints what it would do, one resource a line.
show() {
  local name=$1 status
  while :; do
    status=$(aws cloudformation describe-change-set --stack-name "$STACK" --change-set-name "$name" \
      --query Status --output text)
    case $status in CREATE_PENDING | CREATE_IN_PROGRESS) sleep 3 ;; *) break ;; esac
  done
  if [ "$status" != CREATE_COMPLETE ]; then
    aws cloudformation describe-change-set --stack-name "$STACK" --change-set-name "$name" \
      --query StatusReason --output text >&2
    return 1
  fi
  aws cloudformation describe-change-set --stack-name "$STACK" --change-set-name "$name" \
    --query 'Changes[].ResourceChange.[Action,LogicalResourceId,ResourceType,Replacement]' --output text
}

import() {
  local id bucket profile_role sg lt oidc resources
  aws cloudformation describe-stacks --stack-name "$STACK" > /dev/null 2>&1 \
    && die "the stack exists already: use update"
  id=$(aws ec2 describe-instances --filters Name=tag:Name,Values=sentrara Name=tag:project,Values=sentrara \
    Name=instance-state-name,Values=pending,running,stopping,stopped \
    --query 'Reservations[].Instances[].InstanceId' --output text)
  [[ $id =~ ^i-[0-9a-f]+$ ]] || die "expected one sentrara instance, found: ${id:-none}"
  sg=$(aws ec2 describe-security-groups --filters Name=group-name,Values=sentrara-web \
    --query 'SecurityGroups[0].GroupId' --output text)
  lt=$(aws ec2 describe-launch-templates --launch-template-names sentrara \
    --query 'LaunchTemplates[0].LaunchTemplateId' --output text)
  oidc="arn:aws:iam::$(account):oidc-provider/token.actions.githubusercontent.com"
  bucket=$(sed -n 's/^ *BucketName: //p' "$TEMPLATE")
  profile_role=sentrara-ec2
  resources=$(jq -nc --arg id "$id" --arg sg "$sg" --arg lt "$lt" --arg oidc "$oidc" \
    --arg bucket "$bucket" --arg server "$profile_role" '[
    {ResourceType: "AWS::IAM::OIDCProvider", LogicalResourceId: "GitHubOidc", ResourceIdentifier: {Arn: $oidc}},
    {ResourceType: "AWS::IAM::Role", LogicalResourceId: "PushRole", ResourceIdentifier: {RoleName: "sentrara-github-push"}},
    {ResourceType: "AWS::IAM::RolePolicy", LogicalResourceId: "PushPolicy", ResourceIdentifier: {RoleName: "sentrara-github-push", PolicyName: "ecr-push-sentrara"}},
    {ResourceType: "AWS::IAM::Role", LogicalResourceId: "ServerRole", ResourceIdentifier: {RoleName: $server}},
    {ResourceType: "AWS::IAM::RolePolicy", LogicalResourceId: "ServerPullPolicy", ResourceIdentifier: {RoleName: $server, PolicyName: "ecr-pull-sentrara"}},
    {ResourceType: "AWS::IAM::RolePolicy", LogicalResourceId: "ServerBackupPolicy", ResourceIdentifier: {RoleName: $server, PolicyName: "backup-put-only"}},
    {ResourceType: "AWS::IAM::InstanceProfile", LogicalResourceId: "ServerProfile", ResourceIdentifier: {InstanceProfileName: $server}},
    {ResourceType: "AWS::ECR::Repository", LogicalResourceId: "Gateway", ResourceIdentifier: {RepositoryName: "sentrara/gateway"}},
    {ResourceType: "AWS::ECR::Repository", LogicalResourceId: "Web", ResourceIdentifier: {RepositoryName: "sentrara/web"}},
    {ResourceType: "AWS::ECR::Repository", LogicalResourceId: "Config", ResourceIdentifier: {RepositoryName: "sentrara/config"}},
    {ResourceType: "AWS::EC2::SecurityGroup", LogicalResourceId: "WebSecurityGroup", ResourceIdentifier: {Id: $sg}},
    {ResourceType: "AWS::EC2::LaunchTemplate", LogicalResourceId: "LaunchTemplate", ResourceIdentifier: {LaunchTemplateId: $lt}},
    {ResourceType: "AWS::EC2::Instance", LogicalResourceId: "Server", ResourceIdentifier: {InstanceId: $id}},
    {ResourceType: "AWS::S3::Bucket", LogicalResourceId: "Backups", ResourceIdentifier: {BucketName: $bucket}},
    {ResourceType: "AWS::S3::BucketPolicy", LogicalResourceId: "BackupsPolicy", ResourceIdentifier: {Bucket: $bucket}}]')
  aws cloudformation create-change-set --stack-name "$STACK" --change-set-name import \
    --change-set-type IMPORT --template-body "file://$TEMPLATE" --parameters "$(parameters)" \
    --capabilities CAPABILITY_NAMED_IAM --resources-to-import "$resources" > /dev/null
  show import
  [ -z "$(show import | awk '$1 != "Import"')" ] || die "the import change set does more than import"
  aws cloudformation execute-change-set --stack-name "$STACK" --change-set-name import
  aws cloudformation wait stack-import-complete --stack-name "$STACK"
  echo "imported"
}

update() {
  local name changes
  name=update-$(date -u +%Y%m%d%H%M%S)
  aws cloudformation create-change-set --stack-name "$STACK" --change-set-name "$name" \
    --template-body "file://$TEMPLATE" --parameters "$(parameters)" \
    --capabilities CAPABILITY_NAMED_IAM --tags Key=project,Value=sentrara > /dev/null
  local errors reason
  errors=$(mktemp)
  if ! changes=$(show "$name" 2> "$errors"); then
    reason=$(cat "$errors") && rm -f "$errors"
    aws cloudformation delete-change-set --stack-name "$STACK" --change-set-name "$name"
    case $reason in
      *"didn't contain changes"* | *"No updates are to be performed"*) echo "no change" && return 0 ;;
      *) die "the change set failed: $reason" ;;
    esac
  fi
  rm -f "$errors"
  echo "$changes"
  # Everything here holds state or identity: nothing is replaced or removed by
  # a template edit; that is done by hand, on purpose.
  if awk '$1 == "Remove" || $4 == "True" || $4 == "Conditional"' <<< "$changes" | grep -q .; then
    aws cloudformation delete-change-set --stack-name "$STACK" --change-set-name "$name"
    die "the change set replaces or removes a resource; not applied"
  fi
  aws cloudformation execute-change-set --stack-name "$STACK" --change-set-name "$name"
  aws cloudformation wait stack-update-complete --stack-name "$STACK"
  echo "updated"
}

# The budget's specification; see README.md, "AWS", for why it is not in the stack.
BUDGET='{"BudgetName":"sentrara-monthly","BudgetType":"COST","TimeUnit":"MONTHLY","Limit":"10.0 USD",
  "Notifications":["ACTUAL GREATER_THAN 100 PERCENTAGE","ACTUAL GREATER_THAN 50 PERCENTAGE",
  "ACTUAL GREATER_THAN 80 PERCENTAGE"],"Subscribers":["EMAIL"],"Tags":[{"Key":"project","Value":"sentrara"}]}'

drift() {
  local detection status acc live drifted=0
  detection=$(aws cloudformation detect-stack-drift --stack-name "$STACK" \
    --query StackDriftDetectionId --output text)
  while :; do
    status=$(aws cloudformation describe-stack-drift-detection-status \
      --stack-drift-detection-id "$detection" --query DetectionStatus --output text)
    [ "$status" = DETECTION_IN_PROGRESS ] && sleep 3 && continue
    break
  done
  [ "$status" = DETECTION_COMPLETE ] || die "drift detection: $status"
  local drifts
  drifts=$(aws cloudformation describe-stack-resource-drifts --stack-name "$STACK" --output json)
  jq -r '.StackResourceDrifts[] | "\(.LogicalResourceId)\t\(.StackResourceDriftStatus)"' <<< "$drifts"
  if jq -e '[.StackResourceDrifts[] | select(.StackResourceDriftStatus != "IN_SYNC")] | length > 0' \
    <<< "$drifts" > /dev/null; then
    jq -r '.StackResourceDrifts[] | select(.StackResourceDriftStatus != "IN_SYNC")
      | "\(.LogicalResourceId) \(.StackResourceDriftStatus) \(.PropertyDifferences // [] | map(.PropertyPath) | join(","))"' \
      <<< "$drifts"
    drifted=1
  fi

  # Drift detection does not cover bucket policies: the one statement is read back.
  local bucket policy
  bucket=$(sed -n 's/^ *BucketName: //p' "$TEMPLATE")
  policy=$(aws s3api get-bucket-policy --bucket "$bucket" --query Policy --output text)
  if jq -e --arg b "arn:aws:s3:::$bucket" '.Statement == [{Sid: "TLSOnly", Effect: "Deny",
      Principal: "*", Action: "s3:*", Resource: [$b, ($b + "/*")],
      Condition: {Bool: {"aws:SecureTransport": "false"}}}]' <<< "$policy" > /dev/null; then
    echo "BackupsPolicy IN_SYNC"
  else
    echo "BackupsPolicy MODIFIED: $policy"
    drifted=1
  fi

  acc=$(account)
  live=$(
    aws budgets describe-budget --region us-east-1 --account-id "$acc" --budget-name sentrara-monthly \
      --query 'Budget.{n:BudgetName,t:BudgetType,u:TimeUnit,l:join(`" "`,[BudgetLimit.Amount,BudgetLimit.Unit])}' --output json
    aws budgets describe-notifications-for-budget --region us-east-1 --account-id "$acc" \
      --budget-name sentrara-monthly --output json \
      | jq '[.Notifications[] | "\(.NotificationType) \(.ComparisonOperator) \(.Threshold) \(.ThresholdType // "PERCENTAGE")"
        | sub(" (?<n>[0-9]+)\\.0 "; " \(.n) ")] | sort'
    aws budgets describe-notifications-for-budget --region us-east-1 --account-id "$acc" \
      --budget-name sentrara-monthly --query 'Notifications[]' --output json \
      | jq -c '.[]' | while read -r n; do
        aws budgets describe-subscribers-for-notification --region us-east-1 --account-id "$acc" \
          --budget-name sentrara-monthly --notification "$n" --query 'Subscribers[].SubscriptionType' --output json
      done | jq -s 'add | unique'
    aws budgets list-tags-for-resource --region us-east-1 \
      --resource-arn "arn:aws:budgets::$acc:budget/sentrara-monthly" --query ResourceTags --output json
  )
  if jq -e -s --argjson want "$BUDGET" '
      {BudgetName: .[0].n, BudgetType: .[0].t, TimeUnit: .[0].u, Limit: .[0].l,
       Notifications: .[1], Subscribers: .[2], Tags: .[3]}
      == ($want | .Notifications |= sort)' <<< "$live" > /dev/null; then
    echo "Budget sentrara-monthly IN_SYNC"
  else
    echo "Budget sentrara-monthly MODIFIED: $(jq -c -s . <<< "$live")"
    drifted=1
  fi
  [ "$drifted" = 0 ] || die "drift found"
  echo "no drift"
}

case ${1:-} in
  import | update | drift) "$1" ;;
  *) die "usage: stack.sh import|update|drift" ;;
esac
