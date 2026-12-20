#!/usr/bin/env python3
# Cloud and SaaS audit logs for the incident, in cloud/. The countryinfo-db secret (read at 08:15) also held an Azure service principal secret,
# a GCP service account key and a CI GitHub token; the attacker (203.0.113.66) tries each, and sprays the admin's Okta account.
# - guardduty_findings.json (GetFindings shape) and securityhub_asff.json (the same findings in ASFF 2018-10-08)
# - azure_activity.jsonl (Activity Log export, listKeys succeeds, role assignment denied), entra_signin_serviceprincipal.jsonl
# - gcp_audit.jsonl (Cloud Audit Logs LogEntry, list objects allowed, key creation denied)
# - okta_system_log.json (password spray, MFA push denied x2, then allowed), github_audit.jsonl (clone, zip download, PAT use, denied hook)
# All identifiers are documentation values: account 123456789012, tenant/subscription 00000000-..., project test-files-0000.
import json
from datetime import timedelta

from incident import ADMIN, ADMIN_USER, ATTACKER, POD, at, iso, out

cloud = out / 'cloud'
ACCOUNT, REGION = '123456789012', 'eu-north-1'
TENANT = '00000000-0000-4000-8000-00000000aaaa'
SUBSCRIPTION = '00000000-0000-4000-8000-00000000bbbb'
SP_APP_ID, SP_OBJECT_ID = '00000000-0000-4000-8000-00000000cccc', '00000000-0000-4000-8000-00000000dddd'
GCP_PROJECT, GCP_SA = 'test-files-0000', 'countryinfo@test-files-0000.iam.gserviceaccount.com'
CLUSTER_ARN = f'arn:aws:eks:{REGION}:{ACCOUNT}:cluster/test-files'


def guardduty_finding(number, finding_type, severity, title, t, resource, action, count=1):
    return {'AccountId': ACCOUNT, 'Arn': f'arn:aws:guardduty:{REGION}:{ACCOUNT}:detector/0a1b2c3d4e5f60718293a4b5c6d7e8f9/finding/tf{number:030d}',
            'CreatedAt': iso(t), 'UpdatedAt': iso(t + timedelta(minutes=5)), 'Id': f'tf{number:030d}', 'Partition': 'aws', 'Region': REGION,
            'SchemaVersion': '2.0', 'Severity': severity, 'Title': title, 'Type': finding_type,
            'Description': f'{title}. Test data from test_files.', 'Resource': resource, 'Service': {
                'Action': action, 'Archived': False, 'Count': count, 'DetectorId': '0a1b2c3d4e5f60718293a4b5c6d7e8f9', 'EventFirstSeen': iso(t),
                'EventLastSeen': iso(t + timedelta(minutes=2)), 'ResourceRole': 'TARGET', 'ServiceName': 'guardduty'}}


REMOTE = {'IpAddressV4': ATTACKER, 'Organization': {'Asn': '64511', 'AsnOrg': 'TEST-NET-3', 'Isp': 'Documentation', 'Org': 'Documentation'},
          'Country': {'CountryName': 'Norway'}}
IAM_RESOURCE = {'ResourceType': 'AccessKey', 'AccessKeyDetails': {'AccessKeyId': 'AKIAIOSFODNN7EXAMPLE', 'PrincipalId': 'AIDAEXAMPLEEXAMPLE001',
                                                                   'UserName': 'test-files', 'UserType': 'IAMUser'}}
FINDINGS = [
    guardduty_finding(1, 'Execution:Kubernetes/ExecInKubeSystemPod', 5.0, 'Command executed inside a pod by an unusual caller', at(8, 15, 40),
                      {'ResourceType': 'EKSCluster', 'EksClusterDetails': {'Name': 'test-files', 'Arn': CLUSTER_ARN}, 'KubernetesDetails': {
                          'KubernetesUserDetails': {'Username': 'system:serviceaccount:test-files:default'},
                          'KubernetesWorkloadDetails': {'Name': POD, 'Namespace': 'test-files', 'Type': 'pods'}}},
                      {'ActionType': 'KUBERNETES_API_CALL', 'KubernetesApiCallAction': {'RequestUri': f'/api/v1/namespaces/test-files/pods/{POD}/exec',
                                                                                         'Verb': 'create', 'SourceIps': [ATTACKER], 'StatusCode': 101,
                                                                                         'RemoteIpDetails': REMOTE}}),
    guardduty_finding(2, 'UnauthorizedAccess:IAMUser/MaliciousIPCaller.Custom', 8.0, 'API called from an IP on a custom threat list', at(8, 21),
                      IAM_RESOURCE, {'ActionType': 'AWS_API_CALL', 'AwsApiCallAction': {'Api': 'GetCallerIdentity', 'CallerType': 'Remote IP',
                                                                                         'ServiceName': 'sts.amazonaws.com', 'RemoteIpDetails': REMOTE}}),
    guardduty_finding(3, 'Discovery:IAMUser/AnomalousBehavior', 5.0, 'Unusual discovery calls with the access key', at(8, 21, 30), IAM_RESOURCE,
                      {'ActionType': 'AWS_API_CALL', 'AwsApiCallAction': {'Api': 'ListBuckets', 'CallerType': 'Remote IP', 'ServiceName': 's3.amazonaws.com',
                                                                         'RemoteIpDetails': REMOTE}}, count=3),
]


def asff(finding):
    severity = finding['Severity']
    label = 'HIGH' if severity >= 7 else 'MEDIUM' if severity >= 4 else 'LOW'
    resource_type = 'AwsEksCluster' if finding['Resource']['ResourceType'] == 'EKSCluster' else 'AwsIamAccessKey'
    resource_id = CLUSTER_ARN if resource_type == 'AwsEksCluster' else 'AKIAIOSFODNN7EXAMPLE'
    return {'SchemaVersion': '2018-10-08', 'Id': finding['Arn'], 'ProductArn': f'arn:aws:securityhub:{REGION}::product/aws/guardduty',
            'ProductName': 'GuardDuty', 'CompanyName': 'Amazon', 'Region': REGION, 'GeneratorId': f'arn:aws:guardduty:{REGION}:{ACCOUNT}:detector/0a1b2c3d4e5f60718293a4b5c6d7e8f9',
            'AwsAccountId': ACCOUNT, 'Types': [f'TTPs/{finding["Type"]}'], 'FirstObservedAt': finding['Service']['EventFirstSeen'],
            'LastObservedAt': finding['Service']['EventLastSeen'], 'CreatedAt': finding['CreatedAt'], 'UpdatedAt': finding['UpdatedAt'],
            'Severity': {'Product': severity, 'Label': label, 'Normalized': int(severity * 10)}, 'Title': finding['Title'],
            'Description': finding['Description'], 'Network': {'Direction': 'IN', 'SourceIpV4': ATTACKER},
            'Resources': [{'Type': resource_type, 'Id': resource_id, 'Partition': 'aws', 'Region': REGION}],
            'Workflow': {'Status': 'NEW'}, 'RecordState': 'ACTIVE', 'ProductFields': {'aws/guardduty/service/count': str(finding['Service']['Count'])}}


ASFF_REQUIRED = ('SchemaVersion', 'Id', 'ProductArn', 'GeneratorId', 'AwsAccountId', 'CreatedAt', 'UpdatedAt', 'Severity', 'Title', 'Description', 'Resources')


def azure_activity():
    base = {'tenantId': TENANT, 'category': 'Administrative', 'level': 'Informational', 'callerIpAddress': ATTACKER,
            'identity': {'claims': {'appid': SP_APP_ID, 'idtyp': 'app', 'http://schemas.microsoft.com/identity/claims/objectidentifier': SP_OBJECT_ID}}}
    storage = f'/subscriptions/{SUBSCRIPTION}/resourceGroups/test-files/providers/Microsoft.Storage/storageAccounts/testfilesdata'
    records = [
        {'time': iso(at(8, 23)), 'resourceId': storage, 'operationName': 'MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION', 'resultType': 'Success',
         'resultSignature': 'Succeeded.OK', 'correlationId': '00000000-0000-4000-8000-000000000101', 'durationMs': '210'},
        {'time': iso(at(8, 23, 40)), 'resourceId': f'/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleAssignments/'
                                                   '00000000-0000-4000-8000-000000000102',
         'operationName': 'MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE', 'resultType': 'Failure', 'resultSignature': 'Failed.Forbidden', 'level': 'Error',
         'correlationId': '00000000-0000-4000-8000-000000000102', 'durationMs': '35',
         'properties': {'statusCode': 'Forbidden', 'statusMessage': '{"error":{"code":"AuthorizationFailed","message":"The client does not have '
                                                                   'authorization to perform action Microsoft.Authorization/roleAssignments/write"}}'}},
    ]
    return [base | record for record in records]


def entra_signins():
    def signin(t, error, failure):
        return {'time': iso(t), 'tenantId': TENANT, 'category': 'ServicePrincipalSignInLogs', 'operationName': 'Sign-in activity', 'resultType': str(error),
                'resultDescription': failure, 'callerIpAddress': ATTACKER, 'properties': {
                    'id': f'00000000-0000-4000-8000-0000000002{error % 100:02d}', 'createdDateTime': iso(t), 'appId': SP_APP_ID,
                    'servicePrincipalId': SP_OBJECT_ID, 'servicePrincipalName': 'countryinfo-ci', 'ipAddress': ATTACKER,
                    'resourceDisplayName': 'Azure Resource Manager', 'resourceId': '00000000-0000-4000-8000-0000000003aa',
                    'clientCredentialType': 'clientSecret', 'status': {'errorCode': error, 'failureReason': failure},
                    'location': {'countryOrRegion': 'NO'}, 'conditionalAccessStatus': 'notApplied'}}

    return [signin(at(8, 22, 50), 7000215, 'Invalid client secret provided.'), signin(at(8, 22, 55), 0, '')]


def gcp_audit():
    def entry(t, method, resource, granted, code=0):
        payload = {'@type': 'type.googleapis.com/google.cloud.audit.AuditLog', 'serviceName': method.split('.')[0] + '.googleapis.com'
                   if not method.startswith('google.iam') else 'iam.googleapis.com', 'methodName': method, 'resourceName': resource,
                   'authenticationInfo': {'principalEmail': GCP_SA, 'serviceAccountKeyName': f'//iam.googleapis.com/projects/{GCP_PROJECT}/serviceAccounts/'
                                                                                             f'{GCP_SA}/keys/0f1e2d3c4b5a69788796a5b4c3d2e1f0a9b8c7d6'},
                   'requestMetadata': {'callerIp': ATTACKER, 'callerSuppliedUserAgent': 'google-cloud-sdk gcloud/550.0.0'},
                   'authorizationInfo': [{'resource': resource, 'permission': method.rsplit('.', 1)[-1], 'granted': granted}]}
        if code:
            payload['status'] = {'code': code, 'message': 'PERMISSION_DENIED'}
        return {'protoPayload': payload, 'insertId': f'tf{int(t.timestamp())}', 'resource': {'type': 'gcs_bucket' if 'storage' in method else 'service_account',
                                                                                            'labels': {'project_id': GCP_PROJECT}},
                'timestamp': iso(t), 'severity': 'ERROR' if code else 'INFO', 'logName': f'projects/{GCP_PROJECT}/logs/cloudaudit.googleapis.com%2Fdata_access'
                if 'storage' in method else f'projects/{GCP_PROJECT}/logs/cloudaudit.googleapis.com%2Factivity', 'receiveTimestamp': iso(t + timedelta(seconds=1))}

    return [entry(at(8, 24), 'storage.objects.list', f'projects/_/buckets/{GCP_PROJECT}-exports', True),
            entry(at(8, 24, 30), 'google.iam.admin.v1.CreateServiceAccountKey', f'projects/{GCP_PROJECT}/serviceAccounts/{GCP_SA}', False, code=7)]


def okta():
    def event(t, event_type, outcome, reason, severity='INFO'):
        return {'uuid': f'00000000-0000-4000-8000-{int(t.timestamp()) % 10**12:012d}', 'published': iso(t), 'eventType': event_type, 'version': '0',
                'severity': severity, 'displayMessage': event_type, 'actor': {'id': '00u1testfiles0000001', 'type': 'User', 'alternateId': ADMIN_USER,
                                                                              'displayName': 'Admin'},
                'client': {'userAgent': {'rawUserAgent': 'python-requests/2.32.5', 'os': 'Unknown', 'browser': 'UNKNOWN'}, 'zone': 'null',
                           'device': 'Unknown', 'ipAddress': ATTACKER, 'geographicalContext': {'country': 'Norway'}},
                'outcome': {'result': outcome, 'reason': reason}, 'transaction': {'type': 'WEB', 'id': f'tf{int(t.timestamp())}'},
                'securityContext': {'asNumber': 64511, 'asOrg': 'documentation', 'isp': 'documentation', 'isProxy': False},
                'target': [{'id': '00u1testfiles0000001', 'type': 'User', 'alternateId': ADMIN_USER}]}

    return [*[event(at(8, 31, n * 4), 'user.session.start', 'FAILURE', 'INVALID_CREDENTIALS', 'WARN') for n in range(3)],
            event(at(8, 31, 20), 'user.session.start', 'SUCCESS', None),
            *[event(at(8, 31, 30 + n * 10), 'user.mfa.okta_verify.deny_push', 'FAILURE', 'User rejected Okta push verify', 'WARN') for n in range(2)],
            event(at(8, 32, 10), 'user.authentication.auth_via_mfa', 'SUCCESS', None),
            event(at(8, 33), 'user.account.update_password', 'SUCCESS', None),
            {**event(at(8, 40), 'user.session.end', 'SUCCESS', None), 'client': {'ipAddress': ADMIN, 'userAgent': {'rawUserAgent': 'Mozilla/5.0'}}}]


def github():
    base = {'actor': 'countryinfo-ci', 'actor_ip': ATTACKER, 'org': 'test-files', 'user_agent': 'git/2.52.0', 'programmatic_access_type':
            'Fine-grained personal access token', 'token_id': 41822, 'actor_location': {'country_code': 'NO'}}
    events = [(at(8, 34), 'git.clone', {'repo': 'test-files/countryinfo', 'repository_public': False, 'transport_protocol_name': 'http'}),
              (at(8, 34, 30), 'repo.download_zip', {'repo': 'test-files/infra'}),
              (at(8, 35), 'personal_access_token.access_granted', {'repo': 'test-files/infra'}),
              (at(8, 35, 20), 'hook.create', {'repo': 'test-files/countryinfo', 'config': {'url': 'https://c2.test-files.example/hook'}, 'result': 'denied'})]
    return [base | {'@timestamp': int(t.timestamp() * 1000), '_document_id': f'tf{n:020d}', 'action': action, 'created_at': int(t.timestamp() * 1000)} | extra
            for n, (t, action, extra) in enumerate(events)]


def write_jsonl(name, records):
    (cloud / name).write_text(''.join(json.dumps(r, separators=(',', ':')) + '\n' for r in records))


if __name__ == '__main__':
    cloud.mkdir(exist_ok=True)
    (cloud / 'guardduty_findings.json').write_text(json.dumps({'Findings': FINDINGS}, indent=1) + '\n')
    findings = [asff(f) for f in FINDINGS]
    assert all(key in f for f in findings for key in ASFF_REQUIRED)
    (cloud / 'securityhub_asff.json').write_text(json.dumps({'Findings': findings}, indent=1) + '\n')
    write_jsonl('azure_activity.jsonl', azure_activity())
    write_jsonl('entra_signin_serviceprincipal.jsonl', entra_signins())
    write_jsonl('gcp_audit.jsonl', gcp_audit())
    (cloud / 'okta_system_log.json').write_text(json.dumps(okta(), indent=1) + '\n')
    write_jsonl('github_audit.jsonl', github())
    print(sorted(p.name for p in cloud.iterdir()))
