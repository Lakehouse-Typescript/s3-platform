const invokedName = process.argv[1]?.split(/[\\/]/).pop();
export const cliName = invokedName === 's3-ts' || invokedName === 's3-typescript'
  ? invokedName
  : 's3';
