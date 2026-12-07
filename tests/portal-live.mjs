import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {pathToFileURL} from 'node:url';

const {chromium, webkit, devices} = await import(pathToFileURL(process.env.TTY_PLAYWRIGHT).href);
const url = new URL(process.env.ESP_PORTAL_URL || 'http://192.168.4.1').origin;
const secretFile = process.env.ESP_TTY_PASSWORD_FILE;
const password = secretFile ? (await readFile(secretFile,'utf8')).trimEnd() : null;

for (const [engine, name, settings] of [
  [chromium, 'Chromium', {viewport:{width:1024,height:768}}],
  [webkit, 'iPhone WebKit', devices['iPhone 13']],
]) {
  const browser = await engine.launch();
  try {
    const page = await browser.newPage(settings);
    const errors = [], external = [];
    page.on('pageerror', error => errors.push(error.message));
    page.on('request', request => { if (new URL(request.url()).origin !== url) external.push(request.url()); });
    const info = await (await page.request.get(url+'/info')).json();
    assert.equal(info.ip,'','Expected the ESP setup AP with its upstream station disconnected');
    assert.equal(info.relay,'waiting');
    if (process.env.ESP_PORTAL_FRESH === '1') assert.equal(info.configured,false);
    assert.equal((await page.request.post(url+'/tty',{form:{action:'attach'}})).status(),403);
    assert.equal((await page.request.post(url+'/tty',{
      form:{action:'io',csrf:info.csrf,id:'f'.repeat(32)}
    })).status(),409);

    const response = await page.goto(url);
    assert.equal(response.headers()['content-encoding'],'gzip');
    const screen = page.locator('#screen'), input = page.locator('#key-input');
    const type = async text => {
      await input.focus();
      await page.keyboard.insertText(text);
    };
    const cmd = async text => {
      await type(text);
      await page.keyboard.press('Enter');
    };
    if (password) {
      await page.waitForFunction(() => document.querySelector('#screen').textContent.includes('Room password:'));
      await page.getByRole('button',{name:'Show pins'}).click();
      await page.getByText('Unlock the terminal to view pins',{exact:true}).waitFor();
      await page.getByRole('button',{name:'Hide pins'}).click();
      await cmd(password);
    }
    await page.waitForFunction(() => document.querySelector('#screen').textContent.includes('ESP-TTY'));
    assert.equal(await page.locator('#wifi-dialog').isVisible(),false);
    assert.equal(await page.locator('#pins').isVisible(),false);
    await page.getByRole('button',{name:'Wi-Fi setup',exact:true}).click();
    const wifi = page.getByRole('dialog',{name:'Wi-Fi setup'});
    await wifi.getByRole('textbox',{name:'Wi-Fi network',exact:true}).waitFor();
    if (process.env.ESP_PORTAL_FRESH === '1') {
      const mode = wifi.getByLabel('Chat access');
      const room = wifi.getByLabel('Room password');
      assert.equal(await mode.inputValue(),'open');
      assert.equal(await room.isVisible(),false);
      await mode.selectOption('locked');
      await room.waitFor();
      assert.equal(await room.getAttribute('required'),'');
      await mode.selectOption('open');
      assert.equal(await room.isEnabled(),false);
    }
    await wifi.getByRole('button',{name:'Close Wi-Fi setup'}).click();
    await wifi.waitFor({state:'hidden'});
    await page.getByRole('button',{name:'Device settings',exact:true}).click();
    const device = page.getByRole('dialog',{name:'Device settings'});
    await device.getByRole('button',{name:'Smaller terminal text'}).click();
    assert.equal(await screen.evaluate(el => getComputedStyle(el).fontSize),'13px');
    await device.getByRole('button',{name:'Close device settings'}).click();
    await page.getByRole('button',{name:'Show pins'}).click();
    const led = page.locator('#pin-list li').filter({has:page.getByText('LED',{exact:true})});
    await led.getByText('off',{exact:true}).waitFor();
    try {
      await cmd('gpio mode LED out 1');
      await led.getByText('out · 1',{exact:true}).waitFor();
      await cmd('gpio write LED 0');
      await led.getByText('out · 0',{exact:true}).waitFor();
      await cmd('gpio watch 500');
      await page.waitForFunction(() => document.querySelector('#screen').textContent.includes('GPIO live'));
      await page.keyboard.press('Control+c');
      await page.waitForFunction(() => !document.querySelector('#screen').textContent.includes('GPIO live'));
      await page.getByRole('button',{name:'Hide pins'}).click();
      await page.keyboard.press('Control+c');
      await type('gpio');
      await page.keyboard.press('Space');
      await type('reaxd LED');
      await page.keyboard.press('ArrowLeft');
      await page.keyboard.press('ArrowLeft');
      await page.keyboard.press('ArrowLeft');
      await page.keyboard.press('ArrowLeft');
      await page.keyboard.press('ArrowLeft');
      await page.keyboard.press('Backspace');
      await page.waitForFunction(() => document.querySelector('#screen').textContent.includes('> gpio read LED'));
      await page.keyboard.press('Enter');
      await page.waitForFunction(() => document.querySelector('#screen').textContent.includes('LED (GPIO15)  out  0'));
      await page.keyboard.press('ArrowUp');
      await page.waitForFunction(() => document.querySelector('#screen').textContent.trimEnd().endsWith('> gpio read LED'));
    } finally {
      await page.keyboard.press('Control+c');
      await cmd('gpio mode LED off');
      await page.waitForFunction(() => document.querySelector('#screen').textContent.includes('LED (GPIO15)  off'));
    }
    await page.reload();
    await page.waitForFunction(() => document.querySelector('#screen').textContent.startsWith('> '));
    assert.equal(await screen.evaluate(el => getComputedStyle(el).fontSize),'13px');
    await cmd('clear');
    await cmd('/quit');
    await page.getByText('Terminal closed. Click the terminal to reconnect.',{exact:true}).waitFor();
    assert.deepEqual(errors,[]);
    assert.deepEqual(external,[]);
    console.log('PASS '+name+' raw terminal, mobile key input, GPIO drawer, alternate screen, Wi-Fi and device dialogs, reload and quit over offline AP');
  } finally { await browser.close(); }
}
