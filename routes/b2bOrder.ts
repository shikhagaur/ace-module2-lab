/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

function isMalicious (code: string): boolean {
  if (typeof code !== 'string') return true

  // 1. Decode hex, unicode, and octal escapes to normal characters
  let decoded = code
  try {
    // Decode Unicode code point escapes like \u{1f600}
    decoded = decoded.replace(/\\u\{([0-9a-fA-F]+)\}/g, (_, hex) => {
      return String.fromCodePoint(parseInt(hex, 16))
    })
    // Decode standard Unicode escapes like \u0063
    decoded = decoded.replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => {
      return String.fromCharCode(parseInt(hex, 16))
    })
    // Decode Hex escapes like \x63
    decoded = decoded.replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) => {
      return String.fromCharCode(parseInt(hex, 16))
    })
    // Decode Octal escapes like \143 (c)
    decoded = decoded.replace(/\\([0-7]{1,3})/g, (_, octal) => {
      return String.fromCharCode(parseInt(octal, 8))
    })
  } catch (e) {
    return true
  }

  // 2. Perform direct check on lowercased decoded string
  const lowerDecoded = decoded.toLowerCase()
  
  // We allow "safeeval" but block raw "eval"
  const cleanLower = lowerDecoded.replace(/safeeval/g, '')

  const blacklist = [
    'constructor',
    'prototype',
    '__proto__',
    'process',
    'require',
    'import',
    'exec',
    'spawn',
    'global',
    'function',
    'object',
    'reflect',
    'proxy',
    'eval',
    'child_process',
    'charcode', // String.fromCharCode
    'codepoint' // String.fromCodePoint
  ]

  for (const word of blacklist) {
    if (cleanLower.includes(word)) {
      return true
    }
  }

  // 3. Normalize string by stripping quotes, operators, punctuation, brackets, and whitespace.
  const normalized = cleanLower.replace(/[\s'"`\\+\-*\/=%&|^!~<>?:;.,()\[\]{}]/g, '')

  for (const word of blacklist) {
    if (normalized.includes(word)) {
      return true
    }
  }

  return false
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''

      if (typeof orderLinesData === 'string' && isMalicious(orderLinesData)) {
        res.status(400).json({ status: 'error', message: 'Malicious activity detected.' })
        return
      }

      try {
        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
