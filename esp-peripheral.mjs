#!/usr/bin/env node
import {once} from 'node:events';
import {open, readFile, rm} from 'node:fs/promises';
import {resolve} from 'node:path';
import {fileURLToPath, pathToFileURL} from 'node:url';
import {setTimeout as wait} from 'node:timers/promises';

const usage = `Usage: node esp-peripheral.mjs <command>
  status | mode serial|hid|drive|audio|off
  key USAGE [MODIFIERS] | mouse X Y [WHEEL [BUTTONS]] | release
  disk-read FILE | disk-write FILE
  audio capture|play|duplex (16 kHz, signed 16-bit LE mono PCM)
Set ESP_TTY_KEY_FILE and, when needed, ESP_TTY_PASSWORD_FILE.
Set TTY_REPO if the tty checkout is not adjacent to esp-tty.
Set ESP_TTY_ROUTES_FILE to override the stock firmware registry.`;

function command(args) {
  const [action, ...values] = args;
  if (['key', 'mouse'].includes(action)) {
    const keys = action === 'key' ? ['usage', 'modifiers'] : ['x', 'y', 'wheel', 'buttons'];
    if (values.length >= (action === 'key' ? 1 : 2) && values.length <= keys.length &&
        values.every(value => /^(-?\d+|0x[\da-f]+)$/i.test(value) && Number.isSafeInteger(Number(value)))) {
      return {action, ...Object.fromEntries(values.map((value, i) => [keys[i], Number(value)]))};
    }
  } else if (['status', 'release'].includes(action) && !values.length) {
    return {action};
  } else if (values.length === 1) {
    const [value] = values;
    if (action === 'mode' && ['serial', 'hid', 'drive', 'audio', 'off'].includes(value)) return {action, mode:value};
    if (action === 'audio' && ['capture', 'play', 'duplex'].includes(value)) return {action, direction:value};
    if (['disk-read', 'disk-write'].includes(action)) return {action, path:value};
  }
  throw new Error(usage);
}

const size = 512 * 1024;
const sector = 512;

async function download(request, pathname) {
  const {revision} = await request({action:'disk-info'});
  const file = await open(pathname, 'wx');
  let complete = false;
  try {
    for (let offset = 0; offset < size; offset += sector) {
      const response = await request({action:'disk-read', offset, revision});
      const data = Buffer.from(response.data, 'base64');
      if (data.length !== sector) throw new Error('Invalid drive sector from ESP-TTY');
      const {bytesWritten} = await file.write(data, 0, data.length, offset);
      if (bytesWritten !== sector) throw new Error('Could not write the drive sector locally');
    }
    await file.sync();
    complete = true;
  } finally {
    await file.close();
    if (!complete) await rm(pathname, {force:true});
  }
}

async function upload(request, pathname) {
  const metadata = await open(pathname, 'r');
  let image;
  try {
    const stat = await metadata.stat();
    if (!stat.isFile() || stat.size !== size) throw new Error('A drive image must be a regular 512 KiB file');
    image = await readFile(metadata);
    if (image.length !== size) throw new Error('The drive image changed while reading it');
  } finally {
    await metadata.close();
  }
  await request({action:'disk-begin', size});
  try {
    for (let offset = 0; offset < size; offset += sector) {
      await request({action:'disk-write', offset, data:image.subarray(offset, offset + sector).toString('base64')});
    }
    await request({action:'disk-commit'});
  } catch (error) {
    await request({action:'disk-abort'}).catch(() => {});
    throw error;
  }
}

async function audio(client, request, direction) {
  const {socket, ready} = client.connect();
  await ready;
  const capture = direction !== 'play', play = direction !== 'capture';
  const shutdown = new AbortController();
  let disconnected = false, outputReady = true, dropped = 0;
  const onMessage = socket.onmessage, onClose = socket.onclose;
  const stop = () => {
    shutdown.abort();
    if (play) process.stdin.destroy();
  };
  socket.onclose = event => {
    disconnected = true;
    stop();
    onClose(event);
  };
  socket.onmessage = event => {
    if (typeof event.data === 'string') return onMessage(event);
    if (!capture) return;
    if (!outputReady) {
      ++dropped;
      return;
    }
    outputReady = process.stdout.write(Buffer.from(event.data));
    if (!outputReady) process.stdout.once('drain', () => { outputReady = true; });
  };
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
  let keepalive;
  try {
    await request({action:'audio-start', direction});
    keepalive = setInterval(() => socket.send('{"type":"ping","v":1}'), 10000);
    if (play) {
      const pcm = Buffer.alloc(640);
      let used = 0;
      const send = async () => {
        const start = performance.now();
        socket.send(Uint8Array.from(pcm.subarray(0, used)));
        await socket.winner?.sending;
        await wait(Math.max(0, 20 - (performance.now() - start)), undefined, {signal:shutdown.signal});
        used = 0;
      };
      for await (const chunk of process.stdin) {
        for (let cursor = 0; cursor < chunk.length && !shutdown.signal.aborted;) {
          const length = Math.min(pcm.length - used, chunk.length - cursor);
          chunk.copy(pcm, used, cursor, cursor + length);
          used += length;
          cursor += length;
          if (used === pcm.length) await send();
        }
      }
      if (used % 2) throw new Error('PCM input ends with an incomplete 16-bit sample');
      if (used) await send();
      await wait(150, undefined, {signal:shutdown.signal});
    } else if (!shutdown.signal.aborted) {
      await once(shutdown.signal, 'abort');
    }
  } catch (error) {
    if (!shutdown.signal.aborted) throw error;
  } finally {
    clearInterval(keepalive);
    process.removeListener('SIGINT', stop);
    process.removeListener('SIGTERM', stop);
    socket.onmessage = onMessage;
    socket.onclose = onClose;
    if (!disconnected) await request({action:'audio-stop'}).catch(() => {});
    if (dropped) console.error(`Dropped ${dropped} audio frames because stdout was busy.`);
  }
  if (disconnected) throw new Error('ESP-TTY audio disconnected');
}

async function main(args) {
  if (!args.length || args[0] === '--help') {
    console.log(usage);
    return;
  }
  const requestArgs = command(args);
  const clientModule = process.env.TTY_REPO ?
    pathToFileURL(resolve(process.env.TTY_REPO, 'scripts/esp-gpio.mjs')) :
    new URL('../tty/scripts/esp-gpio.mjs', import.meta.url);
  const {EspGpio, espOptions} = await import(clientModule);
  // Use the actual stock firmware carriers rather than TTY's ESP-only
  // subset, which can omit the MQTT/NATS route the node selected.
  const routesFile = process.env.ESP_TTY_ROUTES_FILE ||
    fileURLToPath(new URL('./providers.production.json', import.meta.url));
  const client = new EspGpio(await espOptions({...process.env, ESP_TTY_ROUTES_FILE:routesFile}));
  const request = args => client.request('peripheral', args);
  try {
    const {action, path, direction} = requestArgs;
    if (action === 'disk-read') await download(request, path);
    else if (action === 'disk-write') await upload(request, path);
    else if (action === 'audio') await audio(client, request, direction);
    else {
      const {type, id, v, ok, ...status} = await request(requestArgs);
      console.log(JSON.stringify(status, null, 2));
    }
  } finally {
    client.close();
  }
}

main(process.argv.slice(2)).catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
