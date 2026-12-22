import { Server } from 'node:http';
import { FileObjectStore } from '../../dist/storage/file-store.js';

if (process.env.S3_TEST_FAULT === 'startup') {
  FileObjectStore.open = async () => { throw 'startup fault'; };
}
if (process.env.S3_TEST_FAULT === 'requests') {
  let count = 0;
  FileObjectStore.prototype.listBuckets = async () => {
    if (count++ === 0) throw 'storage fault';
    throw new Error('disk fault');
  };
}
if (process.env.S3_TEST_FAULT === 'shutdown' || process.env.S3_TEST_FAULT === 'close') {
  const close = FileObjectStore.prototype.close;
  FileObjectStore.prototype.close = async function () {
    await new Promise((resolve) => setTimeout(resolve, 200));
    return close.call(this);
  };
}
if (process.env.S3_TEST_FAULT === 'close') {
  const close = Server.prototype.close;
  Server.prototype.close = function (callback) {
    return close.call(this, (error) => callback(error ?? new Error('close fault')));
  };
}
