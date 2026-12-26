#!/usr/bin/env node
/**
 * GitHub Action node20 entrypoint for RevClamp SpecTrace CI Gate.
 * Pure Node.js ESM with zero shell execution and zero external dependencies.
 */
import { runSpecTraceAction } from '../lib/action_runner.mjs';

const res = await runSpecTraceAction({ env: process.env, cwd: process.cwd() });
if (res.stdout) process.stdout.write(res.stdout);
if (res.stderr) process.stderr.write(res.stderr);
process.exitCode = res.exitCode;
