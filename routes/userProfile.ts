/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { AllHtmlEntities as Entities } from 'html-entities'
import config from 'config'
import fs from 'node:fs/promises'

import * as challengeUtils from '../lib/challengeUtils'
import { themes } from '../views/themes/themes'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'

const entities = new Entities()

function favicon () {
  return utils.extractFilename(config.get('application.favicon'))
}

function evaluateSafeExpression (expr: string): string | null {
  expr = expr.trim()
  if (!expr) return null

  const singleQuoteRegex = /^'([^'\\]*(?:\\.[^'\\]*)*)'/
  const doubleQuoteRegex = /^"([^"\\]*(?:\\.[^"\\]*)*)"/
  const backtickRegex = /^`([^`\\]*(?:\\.[^`\\]*)*)`/
  const numberRegex = /^\d+/
  const plusRegex = /^\+/

  let remaining = expr
  let result = ''
  let lastWasValue = false

  while (remaining.length > 0) {
    remaining = remaining.trimStart()
    if (remaining.length === 0) break

    if (lastWasValue) {
      const plusMatch = remaining.match(plusRegex)
      if (!plusMatch) return null
      remaining = remaining.slice(plusMatch[0].length)
      lastWasValue = false
    } else {
      let matched = false

      const sqMatch = remaining.match(singleQuoteRegex)
      if (sqMatch) {
        const content = sqMatch[1].replace(/\\(.)/g, (m, c) => {
          if (c === 'n') return '\n'
          if (c === 't') return '\t'
          if (c === 'r') return '\r'
          return c
        })
        result += content
        remaining = remaining.slice(sqMatch[0].length)
        lastWasValue = true
        matched = true
      }

      if (!matched) {
        const dqMatch = remaining.match(doubleQuoteRegex)
        if (dqMatch) {
          const content = dqMatch[1].replace(/\\(.)/g, (m, c) => {
            if (c === 'n') return '\n'
            if (c === 't') return '\t'
            if (c === 'r') return '\r'
            return c
          })
          result += content
          remaining = remaining.slice(dqMatch[0].length)
          lastWasValue = true
          matched = true
        }
      }

      if (!matched) {
        const btMatch = remaining.match(backtickRegex)
        if (btMatch) {
          const content = btMatch[1]
          if (content.includes('${')) {
            return null
          }
          const unescapedContent = content.replace(/\\(.)/g, (m, c) => {
            if (c === 'n') return '\n'
            if (c === 't') return '\t'
            if (c === 'r') return '\r'
            return c
          })
          result += unescapedContent
          remaining = remaining.slice(btMatch[0].length)
          lastWasValue = true
          matched = true
        }
      }

      if (!matched) {
        const numMatch = remaining.match(numberRegex)
        if (numMatch) {
          result += numMatch[0]
          remaining = remaining.slice(numMatch[0].length)
          lastWasValue = true
          matched = true
        }
      }

      if (!matched) {
        return null
      }
    }
  }

  if (!lastWasValue) return null

  return result
}

export function getUserProfile () {
  return async (req: Request, res: Response, next: NextFunction) => {
    let template: string
    try {
      template = await fs.readFile('views/userProfile.pug', { encoding: 'utf-8' })
    } catch (err) {
      next(err)
      return
    }

    const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
    if (!loggedInUser) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress)); return
    }

    let user: UserModel | null
    try {
      user = await UserModel.findByPk(loggedInUser.data.id)
    } catch (error) {
      next(error)
      return
    }

    if (!user) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
      return
    }

    let username = user.username

    if (username?.match(/#{(.*)}/) !== null && utils.isChallengeEnabled(challenges.usernameXssChallenge)) {
      req.app.locals.abused_ssti_bug = true
      const code = username?.substring(2, username.length - 1)
      try {
        if (!code) {
          throw new Error('Username is null')
        }
        const evaluated = evaluateSafeExpression(code)
        if (evaluated === null) {
          throw new Error('Unsafe or invalid username expression')
        }
        username = evaluated
      } catch (err) {
        username = '\\' + username
      }
    } else {
      username = '\\' + username
    }

    const themeKey = config.get<string>('application.theme') as keyof typeof themes
    const theme = themes[themeKey] || themes['bluegrey-lightgreen']

    if (username) {
      template = template.replace(/_username_/g, username)
    }
    template = template.replace(/_emailHash_/g, security.hash(user?.email))
    template = template.replace(/_title_/g, entities.encode(config.get<string>('application.name')))
    template = template.replace(/_favicon_/g, favicon())
    template = template.replace(/_bgColor_/g, theme.bgColor)
    template = template.replace(/_textColor_/g, theme.textColor)
    template = template.replace(/_navColor_/g, theme.navColor)
    template = template.replace(/_primLight_/g, theme.primLight)
    template = template.replace(/_primDark_/g, theme.primDark)
    template = template.replace(/_logo_/g, utils.extractFilename(config.get('application.logo')))

    try {
      const pug = (await import('pug')).default
      const fn = pug.compile(template)
      const CSP = `img-src 'self' ${user?.profileImage}; script-src 'self' 'unsafe-eval'`

      challengeUtils.solveIf(challenges.usernameXssChallenge, () => {
        return username && user?.profileImage.match(/;[ ]*script-src(.)*'unsafe-inline'/g) !== null && utils.contains(username, '<script>alert(`xss`)</script>')
      })

      res.set({
        'Content-Security-Policy': CSP
      })

      res.send(fn(user))
    } catch (err) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
    }
  }
}
