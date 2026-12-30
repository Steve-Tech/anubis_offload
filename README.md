# anubis_offload (WebGPU)

A userscript to offload Anubis PoW to WebGPU code.

Difficulties 2-6 all take between 2 and 4 milliseconds using WebGPU. Difficulty 7 takes approximately 70ms, at 1.6 GH/s.
Tested using an Intel Arc A770 using Chromium. Firefox's fingerprint protection rounds the time to hundreds of milliseconds.

To use it, install [`tamperscript.user.js`](./tamperscript.user.js) with tampermonkey (or similar userscript tool) in a WebGPU-capable browser. Anubis checks in your browser should be virtually instantaneous now. The hashrate is printed to the browser console.

Unlike the original `anubis_offload` project, no background server is needed.

## Demo Video

First load is with the userscript disabled, second is enabled (with cookies cleared in between)

https://github.com/user-attachments/assets/7202f863-e068-4abc-9944-643511ffd3ed

## How?

Normally, Anubis [computes PoW](https://github.com/TecharoHQ/anubis/blob/main/docs/docs/design/why-proof-of-work.mdx#how-anubis-proof-of-work-scheme-works) in your browser, using multiple worker threads via the [Web Workers API](https://developer.mozilla.org/en-US/docs/Web/API/Web_Workers_API/Using_web_workers).

I wrote a tampermonkey script to hook the `Worker.postMessage` API to detect messages that look like Anubis PoW challenges and block them (so no PoW happens in your browser anymore). Then it computes the challenge using WebGPU, waits for the result, and fires the `Worker.onmessage` callback just like the original Worker code would've done.

## Why?

I don't like watching a slow progress bar computing SHA-256 in javascript at mere KH/s, knowing that my CPU is capable of MH/s, and that I have a fast GPU on my LAN capable of GH/s. This is particularly relevant if you browse from a low-end device.

It also saves the environment a little, I guess.

## Doesn't this undermine the security of Anubis?

It shouldn't do. The idea behind Anubis seems to be that mass scrapers can't be bothered to bypass it, not that they can't. But also, this tool *doesn't* bypass it - we compute the PoW legitimately!

## Why not just change your user-agent to one that Anubis allows unconditionally?

You can do that, if you want - and there are browser extensions that do it: https://addons.mozilla.org/en-GB/firefox/addon/nopow/

I believe the above extension figures out which pages need a spoofed UA automatically, maybe it's not so bad after all. UA spoofing seems like something more likely to be used by scrapers though, and therefore more likely to get patched out.

## What if a malicious site sends fake PoW requests, to annoy me?

Sure, they could do that, I guess. But malicious sites can compute PoW in your browser anyway. I've set a difficulty cap in `tamperscript.user.js` so it shouldn't waste more than 1 minute or so of compute.

## AI Declaration

Google Gemini AI had written most of my changes to `tamperscript.user.js` and all of `bench.html`. DavidBuchanan314 (the original author of this project) had also used Deepseek for the OpenCL implementation.
