/** A policy that can be attached to several users, groups and roles. */
export interface ManagedPolicy {
  readonly id: string;
  readonly arn: string;
  readonly name: string;
  readonly description: string;
  readonly document: string;
}

function awsPolicy(id: string, name: string, description: string, Action: string | readonly string[]): ManagedPolicy {
  const document = JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action, Resource: '*' }] });
  return { id, name, description, document, arn: `arn:aws:iam::aws:policy/${name}` };
}

/** The policies of AWS that make sense for this server, by ARN. */
export const awsPolicies: ReadonlyMap<string, ManagedPolicy> = new Map([
  awsPolicy('ANPAIWMBCKSKIEE64ZLYK', 'AdministratorAccess', 'Provides full access to AWS services and resources.', '*'),
  awsPolicy('ANPAIFIR6V6BVTRAHWINE', 'AmazonS3FullAccess', 'Provides full access to all buckets.', 's3:*'),
  awsPolicy('ANPAIZTJ4DXE7G6AGAE6M', 'AmazonS3ReadOnlyAccess', 'Provides read only access to all buckets.', ['s3:Get*', 's3:List*']),
  awsPolicy('ANPAI7XKCFMBPM3QQRRVQ', 'IAMFullAccess', 'Provides full access to IAM.', 'iam:*'),
  awsPolicy('ANPAJKSO7NDY4T57MWDSQ', 'IAMReadOnlyAccess', 'Provides read only access to IAM.', ['iam:Get*', 'iam:List*']),
].map((policy) => [policy.arn, policy]));
