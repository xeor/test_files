// cdk synth (offline, env-agnostic). InsecureStack is deliberately insecure.
const cdk = require('aws-cdk-lib');
const { aws_ec2: ec2, aws_iam: iam, aws_kms: kms, aws_rds: rds, aws_s3: s3 } = cdk;

class SecureStack extends cdk.Stack {
  constructor(scope, id, props) {
    super(scope, id, props);
    const key = new kms.Key(this, 'DataKey', { enableKeyRotation: true });
    new s3.Bucket(this, 'Data', {
      bucketName: 'test-files-countryinfo',
      encryption: s3.BucketEncryption.KMS,
      encryptionKey: key,
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      enforceSSL: true,
      versioned: true,
    });
  }
}

class InsecureStack extends cdk.Stack {
  constructor(scope, id, props) {
    super(scope, id, props);
    new s3.Bucket(this, 'Public', {
      bucketName: 'test-files-public',
      publicReadAccess: true,
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ACLS_ONLY,
    });
    const vpc = new ec2.Vpc(this, 'Vpc', { maxAzs: 2, natGateways: 0 });
    const open = new ec2.SecurityGroup(this, 'Open', { vpc, allowAllOutbound: true });
    open.addIngressRule(ec2.Peer.anyIpv4(), ec2.Port.allTraffic());
    new rds.DatabaseInstance(this, 'Db', {
      engine: rds.DatabaseInstanceEngine.POSTGRES,
      vpc,
      vpcSubnets: { subnetType: ec2.SubnetType.PUBLIC },
      publiclyAccessible: true,
      storageEncrypted: false,
      securityGroups: [open],
      credentials: rds.Credentials.fromPassword('admin', cdk.SecretValue.unsafePlainText('NotReal-Passw0rd')),
    });
    const user = new iam.User(this, 'Admin', { userName: 'test-files' });
    user.addToPolicy(new iam.PolicyStatement({ actions: ['*'], resources: ['*'] }));
  }
}

const app = new cdk.App();
new SecureStack(app, 'CountryinfoSecure');
new InsecureStack(app, 'CountryinfoInsecure');
