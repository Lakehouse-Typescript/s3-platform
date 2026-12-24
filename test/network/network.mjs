// A network of Linux namespaces: every node has an address, a firewall and a cable of its own, as if it were a machine.
import { execFileSync } from 'node:child_process';

const run = (...command) => execFileSync(command[0], command.slice(1), { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
const attempt = (...command) => { try { run(...command); return true; } catch { return false; } };
const bridge = 's3bridge';
const space = (name) => `s3-${name}`;

/** Says why there can be no such network here, if that is so. */
export function obstacle() {
  if (process.platform !== 'linux' || process.getuid() !== 0) return 'needs Linux and root';
  for (const [tool, flag] of [['ip', '-V'], ['tc', '-V'], ['nft', '--version']]) if (!attempt(tool, flag)) return `needs ${tool}`;
  if (!attempt('ip', 'netns', 'add', 's3-check')) return 'may not create network namespaces';
  run('ip', 'netns', 'del', 's3-check');
  return false;
}

export class Network {
  constructor(names, { lossPercent, megabits }) {
    this.names = names;
    this.megabits = megabits;
    this.close();
    run('ip', 'link', 'add', bridge, 'type', 'bridge');
    run('ip', 'addr', 'add', '10.99.0.254/24', 'dev', bridge);
    run('ip', 'link', 'set', bridge, 'up');
    for (const name of names) {
      run('ip', 'netns', 'add', space(name));
      run('ip', 'link', 'add', space(name), 'type', 'veth', 'peer', 'name', 'eth0', 'netns', space(name));
      run('ip', 'link', 'set', space(name), 'master', bridge, 'up');
      this.inside(name, 'ip', 'addr', 'add', `${this.address(name)}/24`, 'dev', 'eth0');
      for (const device of ['eth0', 'lo']) this.inside(name, 'ip', 'link', 'set', device, 'up');
      this.limit(name);
      this.inside(name, 'nft', `add table inet s3
        add chain inet s3 loss { type filter hook input priority 0; }
        add rule inet s3 loss iifname eth0 numgen random mod 10000 < ${Math.round(lossPercent * 100)} drop
        add chain inet s3 deaf { type filter hook input priority 1; }`);
    }
  }

  address(name) { return `10.99.0.${this.names.indexOf(name) + 1}`; }
  command(name) { return ['ip', 'netns', 'exec', space(name)]; }
  inside(name, ...command) { run(...this.command(name), ...command); }

  /** Pulls the cable, or puts it back. Nobody hears that connections have ended. */
  plug(name, value) { run('ip', 'link', 'set', space(name), value ? 'up' : 'down'); }

  /** Drops what arrives at a node from the others, either what they start or their answers, while the other direction works. */
  deafen(name, kind) {
    if (kind) this.inside(name, 'nft', 'add', 'rule', 'inet', 's3', 'deaf', 'iifname', 'eth0', 'tcp', kind === 'requests' ? 'dport' : 'sport', '9100', 'drop');
    else this.inside(name, 'nft', 'flush', 'chain', 'inet', 's3', 'deaf');
  }

  limit(name, megabits = this.megabits) {
    const shape = (device) => ['tc', 'qdisc', 'replace', 'dev', device, 'root', 'tbf', 'rate', `${megabits}mbit`, 'burst', '256kbit', 'latency', '50ms'];
    run(...shape(space(name)));
    this.inside(name, ...shape('eth0'));
  }

  close() {
    // A namespace goes in the background, and its cable with it. Deleting one end of the cable takes both at once.
    for (const name of this.names) { attempt('ip', 'link', 'del', space(name)); attempt('ip', 'netns', 'del', space(name)); }
    attempt('ip', 'link', 'del', bridge);
  }
}
