/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, beforeEach } from 'node:test'
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import type * as ChildProcessTypes from 'node:child_process'

const require = createRequire(import.meta.url)
const childProcess = require('node:child_process') as typeof ChildProcessTypes

void describe('diagnostics', () => {
  let testHostConnectivity: (targetHost: string) => Promise<string>

  beforeEach(() => {
    const path = require.resolve('../../utils/diagnostics')
    delete require.cache[path]
    testHostConnectivity = require('../../utils/diagnostics').testHostConnectivity
  })

  void it('should execute ping via execFile with shell disabled for a valid IPv4 host', async (t) => {
    let calledFile: string | undefined
    let calledArgs: readonly string[] | undefined
    let calledOptions: Record<string, unknown> | undefined

    t.mock.method(childProcess, 'execFile', ((file: string, args: readonly string[], options: Record<string, unknown>, cb: (err: Error | null, stdout: string, stderr: string) => void) => {
      calledFile = file
      calledArgs = args
      calledOptions = options
      cb(null, 'PING 127.0.0.1: 56 data bytes\n', '')
      return {} as childProcess.ChildProcess
    }) as any)

    const output = await testHostConnectivity('127.0.0.1')
    assert.equal(output, 'PING 127.0.0.1: 56 data bytes\n')
    assert.equal(calledFile, 'ping')
    assert.deepEqual(calledArgs, ['-c', '1', '127.0.0.1'])
    assert.equal(calledOptions?.shell, false)
  })

  void it('should allow valid IPv6 addresses and hostnames', async (t) => {
    const mock = t.mock.method(childProcess, 'execFile', ((_file: string, _args: readonly string[], _options: Record<string, unknown>, cb: (err: Error | null, stdout: string, stderr: string) => void) => {
      cb(null, 'ok', '')
      return {} as childProcess.ChildProcess
    }) as any)

    await testHostConnectivity('::1')
    await testHostConnectivity('localhost')
    await testHostConnectivity('sub.example-host.com')
    assert.equal(mock.mock.callCount(), 3)
  })

  void it('should reject command injection payloads without invoking execFile', async (t) => {
    const execMock = t.mock.method(childProcess, 'exec', () => {
      throw new Error('exec must not be called')
    })
    const execFileMock = t.mock.method(childProcess, 'execFile', () => {
      throw new Error('execFile must not be called for invalid host')
    })

    const payloads = [
      '127.0.0.1; id',
      '127.0.0.1 && whoami',
      '$(id)',
      '`id`',
      '127.0.0.1 | cat /etc/passwd',
      '127.0.0.1\nid',
      '-c 1 127.0.0.1',
      '--help',
      '',
      '   '
    ]

    for (const payload of payloads) {
      await assert.rejects(
        () => testHostConnectivity(payload),
        { message: 'Invalid target host' }
      )
    }

    assert.equal(execMock.mock.callCount(), 0)
    assert.equal(execFileMock.mock.callCount(), 0)
  })

  void it('should reject non-string targetHost values', async (t) => {
    const execFileMock = t.mock.method(childProcess, 'execFile', () => {
      throw new Error('execFile must not be called')
    })

    await assert.rejects(
      () => testHostConnectivity(null as unknown as string),
      { message: 'Invalid target host' }
    )
    await assert.rejects(
      () => testHostConnectivity(undefined as unknown as string),
      { message: 'Invalid target host' }
    )

    assert.equal(execFileMock.mock.callCount(), 0)
  })
})
