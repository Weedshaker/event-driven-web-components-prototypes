// @ts-check

import { WebWorker } from '../WebWorker.js'
import { Keychain, plaintextSize } from './wormhole-crypto-esm/keychain.bundle.js'

/* global self */

/** @typedef {{ privateKeyEpoch: string, publicKeyEpoch: string }} DERIVED_KEY */
/** @typedef {{ epoch:string, derived?: DERIVED_KEY }} KEY_EPOCH */
/** @typedef {JsonWebKey | string} JSONWEBKEY_STRING */
/** @typedef {{ cryptoKey: CryptoKey, jsonWebKey?: JSONWEBKEY_STRING | string, epoch: string, derived?: DERIVED_KEY }} KEY */
/** @typedef {{ publicKey: KEY, privateKey: KEY }} KEY_PAIR */
/** @typedef {{ text: string|ReadableStream|File, iv: Uint8Array<ArrayBuffer>, name: string, key: KEY_EPOCH, start?: number, length?: number, plaintextSize?:boolean, fileLength?:number }} ENCRYPTED */ // text: JSON.stringify({text: string, epoch: string})
/** @typedef {{ text: string|ReadableStream, epoch: string, encrypted: { epoch: string|null, key: KEY_EPOCH|null }, key: KEY_EPOCH }} DECRYPTED */
/** @typedef {{ error: true, message: string, epoch: string }} GENERATE_SYNC_KEY_ERROR */
/** @typedef {{ error: true, message: string, epoch: string }} GENERATE_ASYNC_KEY_PAIR_ERROR */
/** @typedef {{ error: true, message: string, privateKey: KEY, publicKey: KEY }} DERIVE_ERROR */
/** @typedef {{ error: true, message: string, text: string|ReadableStream|File, key: KEY }} ENCRYPTED_ERROR */
/** @typedef {{ error: true, message: string, encrypted: ENCRYPTED, key: KEY }} DECRYPTED_ERROR */
/** @typedef {{ error: true, message: string, jsonWebKey: JsonWebKey }} JSON_WEB_KEY_TO_CRYPTOKEY_ERROR */
/** @typedef {{ error: true, message: string, cryptoKey: CryptoKey, format: 'jwk' }} CRYPTOKEY_TO_JSON_WEB_KEY_ERROR */

/**
 * As a controller, this component becomes a crypto manager and organizes events
 * Inspired by: https://github.com/mdn/dom-examples/blob/main/web-crypto/derive-key/ecdh.js + https://getstream.io/blog/web-crypto-api-chat/
 * Caches are not async with promises as values, due to minor advantages but higher complexity
 *
 * @export
 * @class Crypto
 */
export default class Crypto extends WebWorker() {
  static #jsonWebCryptoKeysCache = {
    /**
     * caching the cryptoKeys by jsonWebKey as map-key
     *
     * @type {Map<string, CryptoKey>}
     */
    cryptoKeysCache: new Map(),
    /**
     * caching the jsonWebKey by cryptoKey as map-key
     *
     * @type {WeakMap<CryptoKey, JSONWEBKEY_STRING>}
     */
    jsonWebKeysCache: new WeakMap(),
    /**
     * getKeysCache
     *
     * @returns {(key: CryptoKey | JSONWEBKEY_STRING) => CryptoKey | JSONWEBKEY_STRING | undefined}
     */
    get get () {
      return key => {
        if (key instanceof CryptoKey) {
          return this.jsonWebKeysCache.get(key)
        }
        return this.cryptoKeysCache.get(typeof key === 'string'
          ? key
          : JSON.stringify(key)
        )
      }
    },
    /**
     * hasKeysCache
     *
     * @returns {(key: CryptoKey | JSONWEBKEY_STRING) => boolean}
     */
    get has () {
      return key => {
        if (key instanceof CryptoKey) {
          return this.jsonWebKeysCache.has(key)
        }
        return this.cryptoKeysCache.has(typeof key === 'string'
          ? key
          : JSON.stringify(key)
        )
      }
    },
    /**
     * setKeysCache
     *
     * @returns {(jsonWebKey: JSONWEBKEY_STRING, cryptoKey: CryptoKey) => void}
     */
    get set () {
      return (jsonWebKey, cryptoKey) => {
        // @ts-ignore
        this.cryptoKeysCache.set(
          typeof jsonWebKey === 'string'
            ? jsonWebKey
            : JSON.stringify(jsonWebKey),
          cryptoKey
        )
        // @ts-ignore
        this.jsonWebKeysCache.set(
          cryptoKey,
          typeof jsonWebKey === 'string'
            ? JSON.parse(jsonWebKey)
            : jsonWebKey
        )
      }
    }
  }

  /**
   * caching the cryptoKey derived from one public and one private key by the two jsonWebKeys as map-key
   *
   * @type {Map<string, KEY>}
   */
  static #derivedKeysCache = new Map()

  /**
   * caching the encrypted text by the jsonWebKey and plain text as map-key
   * defaults to false and must be used by event.detail.useCache
   *
   * @type {Map<string, ENCRYPTED | ENCRYPTED_ERROR>}
   */
  static #encryptedCache = new Map()

  /**
   * caching the decrypted (plain) text by the jsonWebKey and encrypted text as map-key
   * defaults to false and must be used by event.detail.useCache
   *
   * @type {Map<string, DECRYPTED | DECRYPTED_ERROR>}
   */
  static #decryptedCache = new Map()

  constructor (options = { separator: '<>' }) {
    super()

    this.separator = this.getAttribute('separator') || options.separator
    /** @type {string} */
    this.importMetaUrl = import.meta.url.replace(/(.*\/)(.*)$/, '$1')

    /**
     * Generate Key Event Listener
     *
     * @param {CustomEvent & {detail: {synchronous: boolean, jsonWebKey: boolean, resolve?: () => Promise<(KEY & {jsonWebKey: JSONWEBKEY_STRING;}) | GENERATE_SYNC_KEY_ERROR | CRYPTOKEY_TO_JSON_WEB_KEY_ERROR | KEY | KEY_PAIR | GENERATE_ASYNC_KEY_PAIR_ERROR>}}} event
     * @return {any}
     */
    this.generateKeyEventListener = event => {
      this.respond(event.detail?.resolve, event.detail?.name || 'crypto-generated-key', event.detail?.synchronous
        ? event.detail?.jsonWebKey
          ? this.generateSyncJsonWebKey(event.detail?.algorithm)
          : this.generateSyncKey(event.detail?.algorithm)
        : event.detail?.jsonWebKey
          ? this.generateAsyncJsonWebKeyPair(event.detail?.algorithm)
          : this.generateAsyncKeyPair(event.detail?.algorithm)
      )
    }

    /**
     * Derive Key Event Listener
     *
     * @param {CustomEvent & {detail: {jsonWebKey: boolean, privateKey: KEY, publicKey: KEY, keyUsages: string[], resolve?: () => Promise<KEY & {jsonWebKey: JSONWEBKEY_STRING;} | DERIVE_ERROR | JSON_WEB_KEY_TO_CRYPTOKEY_ERROR | CRYPTOKEY_TO_JSON_WEB_KEY_ERROR | KEY>}}} event
     * @return {any}
     */
    this.deriveKeyEventListener = event => {
      this.respond(event.detail?.resolve, event.detail?.name || 'crypto-derived-key', event.detail?.jsonWebKey
        ? this.deriveSyncJsonWebKeyFromAsyncJsonWebKeyPair(event.detail.privateKey, event.detail.publicKey, event.detail.keyUsages)
        : this.deriveSyncKeyFromAsyncKeyPair(event.detail.privateKey, event.detail.publicKey, event.detail.keyUsages)
      )
    }

    /**
     * Encrypt Event Listener
     *
     * @param {CustomEvent & {detail: {jsonWebKey: boolean, text: string, key: KEY, resolve?: () => Promise<ENCRYPTED | ENCRYPTED_ERROR | JSON_WEB_KEY_TO_CRYPTOKEY_ERROR>}}} event
     * @return {any}
     */
    this.encryptEventListener = event => {
      this.respond(event.detail?.resolve, event.detail?.name || 'crypto-encrypted', event.detail?.jsonWebKey
        ? this.encryptWithJsonWebKey(event.detail.text, event.detail.key, event.detail.iv, event.detail.useCache)
        : this.encrypt(event.detail.text, event.detail.key, event.detail.iv)
      )
    }

    /**
     * Decrypt Event Listener
     *
     * @param {CustomEvent & {detail: {jsonWebKey: boolean, encrypted: ENCRYPTED, key: KEY, resolve?: () => Promise<DECRYPTED | DECRYPTED_ERROR | JSON_WEB_KEY_TO_CRYPTOKEY_ERROR>}}} event
     * @return {any}
     */
    this.decryptEventListener = event => {
      this.respond(event.detail?.resolve, event.detail?.name || 'crypto-decrypted', event.detail?.jsonWebKey
        ? this.decryptWithJsonWebKey(event.detail.encrypted, event.detail.key, event.detail.useCache)
        : this.decrypt(event.detail.encrypted, event.detail.key)
      )
    }

    // await this.jsonWebKeyToCryptoKey(privateKey.jsonWebKey)
    /**
     * jsonWebKeyToCryptoKey Event Listener
     * user this to check the validity of the jsonWebKey
     *
     * @param {CustomEvent & {detail: {jsonWebKey: JsonWebKey, resolve?: () => Promise<CryptoKey | JSON_WEB_KEY_TO_CRYPTOKEY_ERROR>}}} event
     * @return {any}
     */
    this.jsonWebKeyToCryptoKeyEventListener = event => {
      this.respond(event.detail?.resolve, event.detail?.name || 'crypto-json-web-key-to-crypto-key', this.jsonWebKeyToCryptoKey(event.detail.jsonWebKey)
      )
    }
  }

  /**
   * Keep the contract of this class: errors come back as { error: true, message }, never as a rejected promise
   * (WebWorker rejects when the worker throws or a postMessage clone fails)
   *
   * @param {function|string} func
   * @param {any[]} args
   * @return {Promise<any>}
   */
  webWorker (func, ...args) {
    return super.webWorker(func, ...args).catch(error => ({
      error: true,
      message: `Error in crypto web worker: ${error?.message || error}`
    }))
  }

  connectedCallback () {
    this.addEventListener(this.getAttribute('crypto-generate-key') || 'crypto-generate-key', this.generateKeyEventListener)
    this.addEventListener(this.getAttribute('crypto-derive-key') || 'crypto-derive-key', this.deriveKeyEventListener)
    this.addEventListener(this.getAttribute('crypto-encrypt') || 'crypto-encrypt', this.encryptEventListener)
    this.addEventListener(this.getAttribute('crypto-decrypt') || 'crypto-decrypt', this.decryptEventListener)
    this.addEventListener(this.getAttribute('crypto-get-json-web-key-to-crypto-key') || 'crypto-get-json-web-key-to-crypto-key', this.jsonWebKeyToCryptoKeyEventListener)
  }

  disconnectedCallback () {
    this.removeEventListener(this.getAttribute('crypto-generate-key') || 'crypto-generate-key', this.generateKeyEventListener)
    this.removeEventListener(this.getAttribute('crypto-derive-key') || 'crypto-derive-key', this.deriveKeyEventListener)
    this.removeEventListener(this.getAttribute('crypto-encrypt') || 'crypto-encrypt', this.encryptEventListener)
    this.removeEventListener(this.getAttribute('crypto-decrypt') || 'crypto-decrypt', this.decryptEventListener)
    this.removeEventListener(this.getAttribute('crypto-get-json-web-key-to-crypto-key') || 'crypto-get-json-web-key-to-crypto-key', this.jsonWebKeyToCryptoKeyEventListener)
  }

  /** ---generateSyncKey--- */
  /**
   * get new synchronous JsonWebKey
   *
   * @async
   * @param {any} [algorithm=undefined]
   * @returns {Promise<KEY & {jsonWebKey: JSONWEBKEY_STRING}|GENERATE_SYNC_KEY_ERROR|CRYPTOKEY_TO_JSON_WEB_KEY_ERROR>}
   */
  async generateSyncJsonWebKey (algorithm) {
    const key = await this.generateSyncKey(algorithm)
    // @ts-ignore
    if (key.error) return key
    // @ts-ignore
    key.jsonWebKey = await this.cryptoKeyToJsonWebKey(key.cryptoKey)
    // @ts-ignore
    if (key.jsonWebKey.error) return key.jsonWebKey
    // @ts-ignore
    return key
  }

  /**
   * get new synchronous key
   *
   * @async
   * @param {any} [algorithm=undefined]
   * @returns {Promise<KEY|GENERATE_SYNC_KEY_ERROR>}
   */
  async generateSyncKey (algorithm) {
    return this.isSafariMacIos()
      ? Crypto.#_generateSyncKey(Crypto.#epochDateNow, algorithm)
      : this.webWorker(Crypto.#_generateSyncKey, Crypto.#epochDateNow, algorithm)
  }

  /**
   * get new synchronous key
   *
   * @async
   * @static
   * @param {string} epoch
   * @param {any} [algorithm=undefined]
   * @returns {Promise<KEY|GENERATE_SYNC_KEY_ERROR>}
   */
  static async #_generateSyncKey (epoch, algorithm) {
    try {
      return {
        // @ts-ignore
        cryptoKey: await self.crypto.subtle.generateKey(
          algorithm
            ? algorithm
            : {
              name: 'AES-GCM',
              length: 256
            },
          true,
          ['encrypt', 'decrypt']
        ),
        epoch
      }
    } catch (error) {
      return {
        error: true,
        message: `Error generate SyncKey: ${error}`,
        epoch
      }
    }
  }

  /** ---generateAsyncKeyPair--- */
  /**
   * get new asynchronous JsonWebKey pair
   *
   * @async
   * @param {any} [algorithm=undefined]
   * @returns {Promise<KEY_PAIR|GENERATE_ASYNC_KEY_PAIR_ERROR|CRYPTOKEY_TO_JSON_WEB_KEY_ERROR>}
   */
  async generateAsyncJsonWebKeyPair (algorithm) {
    const keys = await this.generateAsyncKeyPair(algorithm)
    // @ts-ignore
    if (keys.error) return keys
    // @ts-ignore
    keys.publicKey.jsonWebKey = await this.cryptoKeyToJsonWebKey(keys.publicKey.cryptoKey)
    // @ts-ignore
    if (keys.publicKey.jsonWebKey.error) return keys.publicKey.jsonWebKey
    // @ts-ignore
    keys.privateKey.jsonWebKey = await this.cryptoKeyToJsonWebKey(keys.privateKey.cryptoKey)
    // @ts-ignore
    if (keys.privateKey.jsonWebKey.error) return keys.privateKey.jsonWebKey
    // @ts-ignore
    return keys
  }

  /**
   * get new asynchronous key pair
   *
   * @async
   * @param {any} [algorithm=undefined]
   * @returns {Promise<KEY_PAIR|GENERATE_ASYNC_KEY_PAIR_ERROR>}
   */
  async generateAsyncKeyPair (algorithm) {
    return this.isSafariMacIos()
      ? Crypto.#_generateAsyncKeyPair(Crypto.#epochDateNow, algorithm)
      : this.webWorker(Crypto.#_generateAsyncKeyPair, Crypto.#epochDateNow, algorithm)
  }

  /**
   * get new asynchronous key pair
   *
   * @async
   * @static
   * @param {string} epoch
   * @param {any} [algorithm=undefined]
   * @returns {Promise<KEY_PAIR|GENERATE_ASYNC_KEY_PAIR_ERROR>}
   */
  static async #_generateAsyncKeyPair (epoch, algorithm) {
    try {
      const { publicKey, privateKey } = await self.crypto.subtle.generateKey(
        algorithm
          ? algorithm
          : {
            name: 'ECDH',
            namedCurve: 'P-384'
          },
        true,
        ['deriveKey', 'deriveBits']
      )
      return {
        publicKey: {
          cryptoKey: publicKey,
          epoch
        },
        privateKey: {
          cryptoKey: privateKey,
          epoch
        }
      }
    } catch (error) {
      return {
        error: true,
        message: `Error generate AsyncKeyPair: ${error}`,
        epoch
      }
    }
  }

  /** ---deriveSyncKeyFromAsyncKeyPair--- */
  /**
   * deriveSyncKeyFromAsyncKeyPair JsonWebKeys
   * typically created with own privateKey and foreign publicKey
   * creates the same key with own privateKey and foreign publicKey as with own publicKey and foreign privateKey
   *
   * @async
   * @param {KEY & {jsonWebKey: JSONWEBKEY_STRING}} privateKey
   * @param {KEY & {jsonWebKey: JSONWEBKEY_STRING}} publicKey
   * @param {KeyUsage[]} [keyUsages=['encrypt', 'decrypt']]
   * @returns {Promise<KEY & {jsonWebKey: JSONWEBKEY_STRING}|DERIVE_ERROR|JSON_WEB_KEY_TO_CRYPTOKEY_ERROR|CRYPTOKEY_TO_JSON_WEB_KEY_ERROR>}
   */
  async deriveSyncJsonWebKeyFromAsyncJsonWebKeyPair (privateKey, publicKey, keyUsages = ['encrypt', 'decrypt']) {
    const mapKey = privateKey.jsonWebKey && publicKey.jsonWebKey
      ? `${typeof privateKey.jsonWebKey === 'string' ? privateKey.jsonWebKey : JSON.stringify(privateKey.jsonWebKey)}${this.separator}${typeof publicKey.jsonWebKey === 'string' ? publicKey.jsonWebKey : JSON.stringify(publicKey.jsonWebKey)}`
      : null
    // @ts-ignore
    if (mapKey && Crypto.#derivedKeysCache.has(mapKey)) return Crypto.#derivedKeysCache.get(mapKey)
    if (!(privateKey.cryptoKey instanceof CryptoKey)) {
      // @ts-ignore
      privateKey.cryptoKey = await this.jsonWebKeyToCryptoKey(privateKey.jsonWebKey)
      // @ts-ignore
      if (privateKey.cryptoKey.error) return privateKey.cryptoKey
    }
    if (!(publicKey.cryptoKey instanceof CryptoKey)) {
      // @ts-ignore
      publicKey.cryptoKey = await this.jsonWebKeyToCryptoKey(publicKey.jsonWebKey)
      // @ts-ignore
      if (publicKey.cryptoKey.error) return publicKey.cryptoKey
    }
    const cryptoKey = await this.deriveSyncKeyFromAsyncKeyPair(privateKey, publicKey, keyUsages)
    // @ts-ignore
    if (cryptoKey.error) return cryptoKey
    // @ts-ignore
    cryptoKey.jsonWebKey = await this.cryptoKeyToJsonWebKey(cryptoKey.cryptoKey)
    // @ts-ignore
    if (cryptoKey.jsonWebKey.error) return cryptoKey.jsonWebKey
    // @ts-ignore
    if (mapKey) Crypto.#derivedKeysCache.set(mapKey, cryptoKey)
    // @ts-ignore
    return cryptoKey
  }

  /**
   * deriveSyncKeyFromAsyncKeyPair
   * typically created with own privateKey and foreign publicKey
   * creates the same key with own privateKey and foreign publicKey as with own publicKey and foreign privateKey
   *
   * @async
   * @param {KEY} privateKey
   * @param {KEY} publicKey
   * @param {KeyUsage[]} [keyUsages=['encrypt', 'decrypt']]
   * @returns {Promise<KEY|DERIVE_ERROR>}
   */
  async deriveSyncKeyFromAsyncKeyPair (privateKey, publicKey, keyUsages = ['encrypt', 'decrypt']) {
    return this.isSafariMacIos()
      ? Crypto.#_deriveSyncKeyFromAsyncKeyPair(privateKey, publicKey, keyUsages, Crypto.#epochDateNow)
      : this.webWorker(Crypto.#_deriveSyncKeyFromAsyncKeyPair, privateKey, publicKey, keyUsages, Crypto.#epochDateNow)
  }

  /**
   * deriveSyncKeyFromAsyncKeyPair
   * typically created with own privateKey and foreign publicKey
   * creates the same key with own privateKey and foreign publicKey as with own publicKey and foreign privateKey
   *
   * @async
   * @static
   * @param {KEY} privateKey
   * @param {KEY} publicKey
   * @param {KeyUsage[]} keyUsages
   * @param {string} epoch
   * @returns {Promise<KEY|DERIVE_ERROR>}
   */
  static async #_deriveSyncKeyFromAsyncKeyPair (privateKey, publicKey, keyUsages, epoch) {
    try {
      return {
        cryptoKey: await self.crypto.subtle.deriveKey(
          {
            name: 'ECDH',
            public: publicKey.cryptoKey
          },
          privateKey.cryptoKey,
          {
            name: 'AES-GCM',
            length: 256
          },
          true,
          keyUsages
        ),
        epoch,
        derived: {
          privateKeyEpoch: privateKey.epoch,
          publicKeyEpoch: publicKey.epoch
        }
      }
    } catch (error) {
      return {
        error: true,
        message: `Error deriving sync key from async key pair: ${error}`,
        privateKey,
        publicKey
      }
    }
  }

  /** ---encrypt--- */
  /**
   * encrypt by JsonWebKeys
   *
   * @async
   * @param {string} text
   * @param {KEY & {jsonWebKey: JSONWEBKEY_STRING}} key
   * @param {Uint8Array} [iv=undefined]
   * @param {boolean} [useCache=false]
   * @returns {Promise<ENCRYPTED | ENCRYPTED_ERROR | JSON_WEB_KEY_TO_CRYPTOKEY_ERROR>}
   */
  async encryptWithJsonWebKey (text, key, iv = undefined, useCache = false) {
    const mapKey = useCache && key.jsonWebKey
      ? `${text}${this.separator}${typeof key.jsonWebKey === 'string' ? key.jsonWebKey : JSON.stringify(key.jsonWebKey)}`
      : null
    // @ts-ignore
    if (mapKey && Crypto.#encryptedCache.has(mapKey)) return Crypto.#encryptedCache.get(mapKey)
    if (!(key.cryptoKey instanceof CryptoKey)) {
      // @ts-ignore
      key.cryptoKey = await this.jsonWebKeyToCryptoKey(key.jsonWebKey)
      // @ts-ignore
      if (key.cryptoKey.error) return key.cryptoKey
    }
    const encrypted = await this.encrypt(text, key, iv)
    // @ts-ignore
    if (encrypted.error) return encrypted
    if (mapKey) Crypto.#encryptedCache.set(mapKey, encrypted)
    return encrypted
  }

  /**
   * encrypt
   *
   * @async
   * @param {string|ReadableStream} text
   * @param {KEY} key
   * @param {Uint8Array} [iv=undefined]
   * @returns {Promise<ENCRYPTED|ENCRYPTED_ERROR>}
   */
  async encrypt (text, key, iv = undefined) {
    if (text instanceof ReadableStream) {
      return this.isSafariMacIos()
        ? Crypto.#_encryptStream(text, key, iv)
        : this.webWorker(`${Crypto.#_encryptStream.toLocaleString()}//import { Keychain } from '${this.importMetaUrl}./wormhole-crypto-esm/keychain.bundle.js'`, text, key, iv)
    }
    return this.isSafariMacIos()
      ? Crypto.#_encrypt(text, key, Crypto.#epochDateNow, iv)
      : this.webWorker(Crypto.#_encrypt, text, key, Crypto.#epochDateNow, iv)
  }

  /**
   * encrypt
   *
   * @async
   * @static
   * @param {string} text
   * @param {KEY} key
   * @param {string} epoch
   * @param {Uint8Array} [iv=undefined]
   * @returns {Promise<ENCRYPTED|ENCRYPTED_ERROR>}
   */
  static async #_encrypt (text, key, epoch, iv = undefined) {
    const name = 'AES-GCM'
    try {
      // IV should be 96 bits long [96 bits / 8 = 12 bytes] and unique for each encryption (https://developer.mozilla.org/en-US/docs/Web/API/AesGcmParams#iv)
      if (!iv) iv = self.crypto.getRandomValues(new Uint8Array(12))
      return {
        text: btoa(Array.from(new Uint8Array(await self.crypto.subtle.encrypt(
          {
            name,
            iv
          },
          key.cryptoKey,
          new TextEncoder().encode(JSON.stringify({
            text,
            epoch
          }))
        )), el => String.fromCharCode(el)).join('')),
        iv,
        name,
        key: {
          epoch: key.epoch,
          derived: key.derived
        }
      }
    } catch (error) {
      return {
        error: true,
        message: `Error encrypting text: ${error}`,
        text,
        key
      }
    }
  }

  /**
   * encryptStream
   *
   * @async
   * @static
   * @param {ReadableStream} stream
   * @param {KEY} key
   * @param {Uint8Array} [iv=undefined]
   * @returns {Promise<ENCRYPTED|ENCRYPTED_ERROR>}
   */
  static async #_encryptStream (stream, key, iv = undefined) {
    const name = 'wormhole-crypto'
    try {
      // no cross reference in webworker
      // const keychain = new Keychain(await Crypto.#_cryptoKeyToUint8Array(key), iv)
      const keychain = new Keychain(new Uint8Array(await crypto.subtle.digest('SHA-256', await crypto.subtle.exportKey('raw', key.cryptoKey))).slice(0, 16), iv)
      return {
        text: await keychain.encryptStream(stream),
        iv: iv || keychain.salt,
        name,
        key: {
          epoch: key.epoch,
          derived: key.derived
        }
      }
    } catch (error) {
      return {
        error: true,
        message: `Error encrypting text: ${error}`,
        text: stream,
        key
      }
    }
  }

  /** ---decrypt--- */
  /**
   * decrypt by JsonWebKeys
   *
   * @async
   * @param {ENCRYPTED} encrypted
   * @param {KEY & {jsonWebKey: JSONWEBKEY_STRING}} key
   * @param {boolean} [useCache=false]
   * @returns {Promise<DECRYPTED|DECRYPTED_ERROR|JSON_WEB_KEY_TO_CRYPTOKEY_ERROR>}
   */
  async decryptWithJsonWebKey (encrypted, key, useCache = false) {
    if (!(encrypted.iv instanceof Uint8Array) && typeof encrypted.iv === 'object') encrypted.iv = new Uint8Array(Object.values(encrypted.iv))
    const mapKey = useCache && key.jsonWebKey
      ? `${encrypted.text}${this.separator}${encrypted.iv}${this.separator}${typeof key.jsonWebKey === 'string' ? key.jsonWebKey : JSON.stringify(key.jsonWebKey)}`
      : null
    // @ts-ignore
    if (mapKey && Crypto.#decryptedCache.has(mapKey)) return Crypto.#decryptedCache.get(mapKey)
    if (!(key.cryptoKey instanceof CryptoKey)) {
      // @ts-ignore
      key.cryptoKey = await this.jsonWebKeyToCryptoKey(key.jsonWebKey)
      // @ts-ignore
      if (key.cryptoKey.error) return key.cryptoKey
    }
    const decrypted = await this.decrypt(encrypted, key)
    // @ts-ignore
    if (decrypted.error) return decrypted
    if (mapKey) Crypto.#decryptedCache.set(mapKey, decrypted)
    return decrypted
  }

  /**
   * decrypt
   *
   * @async
   * @param {ENCRYPTED} encrypted
   * @param {KEY} key
   * @returns {Promise<DECRYPTED|DECRYPTED_ERROR>}
   */
  async decrypt (encrypted, key) {
    // @ts-ignore
    if (encrypted.text instanceof ReadableStream || (typeof encrypted.text.stream === 'function' && encrypted.start !== undefined)) {
      if (encrypted.start !== undefined) {
        // no cross reference in webworker
        // const keychain = new Keychain(await Crypto.#_cryptoKeyToUint8Array(key), encrypted.iv)
        const keychain = new Keychain(new Uint8Array(await crypto.subtle.digest('SHA-256', await crypto.subtle.exportKey('raw', key.cryptoKey))).slice(0, 16), encrypted.iv)
        if (encrypted.plaintextSize) encrypted.length = Math.max(0, plaintextSize(encrypted.length) - encrypted.start)
        if (encrypted.length === undefined || encrypted.length <= 0) return Promise.resolve({
          error: true,
          message: 'No more data available',
          encrypted,
          key
        })
        const { ranges } = await keychain.decryptStreamRange(encrypted.start, encrypted.length, encrypted.fileLength)
        // replace type File with a ReadableStream ranges
        // @ts-ignore
        encrypted.text = ranges.map(range => encrypted.text.stream({
          start: range.offset,
          end: range.offset + range.length - 1
        }))
      }
      if (this.isSafariMacIos()) return Crypto.#_decryptStream(encrypted, key, Crypto.#epochDateNow)
      return this.webWorker(`${Crypto.#_decryptStream.toLocaleString()}//import { Keychain } from '${this.importMetaUrl}./wormhole-crypto-esm/keychain.bundle.js'`, encrypted, key, Crypto.#epochDateNow)
    }
    return this.isSafariMacIos()
      ? Crypto.#_decrypt(encrypted, key, Crypto.#epochDateNow)
      : this.webWorker(Crypto.#_decrypt, encrypted, key, Crypto.#epochDateNow)
  }

  /**
   * decrypt
   *
   * @async
   * @static
   * @param {ENCRYPTED} encrypted
   * @param {KEY} key
   * @param {string} epoch
   * @returns {Promise<DECRYPTED|DECRYPTED_ERROR>}
   */
  static async #_decrypt (encrypted, key, epoch) {
    if (!(encrypted.iv instanceof Uint8Array)) {
      return {
        error: true,
        message: 'Error decrypting; iv not as Uint8Array supplied!',
        encrypted,
        key
      }
    }
    try {
      const decrypted = JSON.parse(new TextDecoder().decode(await self.crypto.subtle.decrypt(
        {
          name: encrypted.name,
          iv: encrypted.iv
        },
        key.cryptoKey,
        // @ts-ignore
        Uint8Array.from(atob(encrypted.text), char => char.charCodeAt(0))
      )))
      if (!decrypted.text || !decrypted.epoch) throw new Error(`JSON with property text was expected at encrypted text! Only decrypt strings which were encrypted with this class. | ${JSON.stringify(decrypted)}`)
      return {
        text: decrypted.text,
        epoch,
        encrypted: {
          epoch: decrypted.epoch,
          key: encrypted.key
        },
        key: {
          epoch: key.epoch,
          derived: key.derived
        }
      }
    } catch (error) {
      return {
        error: true,
        message: `Error decrypting encrypted: ${error}`,
        encrypted,
        key
      }
    }
  }

  /**
   * decrypt
   *
   * @async
   * @static
   * @param {ENCRYPTED} encrypted
   * @param {KEY} key
   * @param {string} epoch
   * @returns {Promise<DECRYPTED|DECRYPTED_ERROR>}
   */
  static async #_decryptStream (encrypted, key, epoch) {
    if (!(encrypted.iv instanceof Uint8Array)) {
      return {
        error: true,
        message: 'Error decrypting; iv not as Uint8Array supplied!',
        encrypted,
        key
      }
    }
    try {
      // no cross reference in webworker
      // const keychain = new Keychain(await Crypto.#_cryptoKeyToUint8Array(key), encrypted.iv)
      const keychain = new Keychain(new Uint8Array(await crypto.subtle.digest('SHA-256', await crypto.subtle.exportKey('raw', key.cryptoKey))).slice(0, 16), encrypted.iv)
      let result
      if (encrypted.start !== undefined) {
        const { decrypt } = await keychain.decryptStreamRange(encrypted.start, encrypted.length, encrypted.fileLength)
        result = decrypt(encrypted.text)
      } else {
        result = await keychain.decryptStream(encrypted.text)
      }
      return {
        text: result,
        epoch,
        encrypted: {
          epoch: null,
          key: null
        },
        key: {
          epoch: key.epoch,
          derived: key.derived
        }
      }
    } catch (error) {
      return {
        error: true,
        message: `Error decrypting encrypted: ${error}`,
        encrypted,
        key
      }
    }
  }

  /**
   * turn normal CryptoKey 256 to a 128-bit key to a Uint8Array with 16 bytes
   *
   * @async
   * @static
   * @param {KEY} key
   * @returns {Promise<Uint8Array>}
   */
  static async #_cryptoKeyToUint8Array (key) {
    return new Uint8Array(await crypto.subtle.digest('SHA-256', await crypto.subtle.exportKey('raw', key.cryptoKey))).slice(0, 16)
  }

  /** ---jsonWebKeyToCryptoKey + cryptoKeyToJsonWebKey--- */
  /**
   * jsonWebKeyToCryptoKey
   *
   * @async
   * @param {JSONWEBKEY_STRING} jsonWebKey
   * @param {AlgorithmIdentifier | RsaHashedImportParams | EcKeyImportParams | HmacImportParams | AesKeyAlgorithm | null} [algorithm=null]
   * @param {ReadonlyArray<KeyUsage> | null} [keyUsages=null]
   * @param {'jwk'} [format='jwk']
   * @returns {Promise<CryptoKey|JSON_WEB_KEY_TO_CRYPTOKEY_ERROR>}
   */
  async jsonWebKeyToCryptoKey (jsonWebKey, algorithm = null, keyUsages = null, format = 'jwk') {
    // @ts-ignore
    if (Crypto.#jsonWebCryptoKeysCache.has(jsonWebKey)) return Crypto.#jsonWebCryptoKeysCache.get(jsonWebKey)
    const cryptoKey = await this.isSafariMacIos()
      // @ts-ignore
      ? Crypto.#_jsonWebKeyToCryptoKey(jsonWebKey, algorithm, keyUsages, format)
      : this.webWorker(Crypto.#_jsonWebKeyToCryptoKey, jsonWebKey, algorithm, keyUsages, format)
    // @ts-ignore
    if (cryptoKey.error) return cryptoKey
    Crypto.#jsonWebCryptoKeysCache.set(jsonWebKey, cryptoKey)
    return cryptoKey
  }

  /**
   * jsonWebKeyToCryptoKey
   *
   * @async
   * @static
   * @param {JsonWebKey} jsonWebKey
   * @param {AlgorithmIdentifier | RsaHashedImportParams | EcKeyImportParams | HmacImportParams | AesKeyAlgorithm | null} algorithm
   * @param {ReadonlyArray<KeyUsage> | null} keyUsages
   * @param {'jwk'} format
   * @returns {Promise<CryptoKey|JSON_WEB_KEY_TO_CRYPTOKEY_ERROR>}
   */
  static async #_jsonWebKeyToCryptoKey (jsonWebKey, algorithm, keyUsages, format) {
    if (!jsonWebKey) {
      return {
        error: true,
        message: 'Error missing JsonWebKey!',
        jsonWebKey
      }
    }
    if (typeof jsonWebKey === 'string') jsonWebKey = JSON.parse(jsonWebKey)
    if (!algorithm) {
      algorithm = {
        name: jsonWebKey.kty === 'oct'
          ? 'AES-GCM'
          : jsonWebKey.kty === 'EC'
            ? 'ECDH'
            : jsonWebKey.kty || 'AES-GCM'
      }
      if (algorithm.name === 'AES-GCM') {
        // @ts-ignore
        algorithm.length = 256
      } else {
        // @ts-ignore
        algorithm.namedCurve = jsonWebKey.crv || 'P-384'
      }
    }
    // avoid duplicate usage error
    if (jsonWebKey.key_ops) jsonWebKey.key_ops = Array.from(new Set(jsonWebKey.key_ops))
    try {
      return await self.crypto.subtle.importKey(
        // @ts-ignore
        format,
        jsonWebKey,
        algorithm,
        true,
        keyUsages || jsonWebKey.key_ops || []
      )
    } catch (error) {
      return {
        error: true,
        message: `Error import JsonWebKey: ${error}`,
        jsonWebKey
      }
    }
  }

  /**
   * cryptoKeyToJsonWebKey
   *
   * @async
   * @param {CryptoKey} cryptoKey
   * @param {'jwk'} [format='jwk']
   * @returns {Promise<JsonWebKey|CRYPTOKEY_TO_JSON_WEB_KEY_ERROR>}
   */
  async cryptoKeyToJsonWebKey (cryptoKey, format = 'jwk') {
    // @ts-ignore
    if (Crypto.#jsonWebCryptoKeysCache.has(cryptoKey)) return Crypto.#jsonWebCryptoKeysCache.get(cryptoKey)
    let jsonWebKey = await this.isSafariMacIos()
      ? Crypto.#_cryptoKeyToJsonWebKey(cryptoKey, format)
      : this.webWorker(Crypto.#_cryptoKeyToJsonWebKey, cryptoKey, format)
    if (jsonWebKey.error) return jsonWebKey
    jsonWebKey = Object.freeze(jsonWebKey)
    Crypto.#jsonWebCryptoKeysCache.set(jsonWebKey, cryptoKey)
    return jsonWebKey
  }

  /**
   * cryptoKeyToJsonWebKey
   *
   * @async
   * @static
   * @param {CryptoKey} cryptoKey
   * @param {'jwk'} format
   * @returns {Promise<JsonWebKey|CRYPTOKEY_TO_JSON_WEB_KEY_ERROR>}
   */
  static async #_cryptoKeyToJsonWebKey (cryptoKey, format) {
    try {
      return await self.crypto.subtle.exportKey(format, cryptoKey)
    } catch (error) {
      return {
        error: true,
        message: `Error import CryptoKey: ${error}`,
        cryptoKey,
        format
      }
    }
  }

  /** ---other--- */
  /**
   * @static
   * @return {string}
   */
  static get #epochDateNow () {
    return JSON.stringify({ epoch: Date.now(), uuid: self.crypto.randomUUID() })
  }

  /**
   * @param {(any)=>void} resolve
   * @param {string|undefined} name
   * @param {any} detail
   * @return {void | any}
   */
  respond (resolve, name, detail) {
    if (typeof resolve === 'function') return resolve(detail)
    if (typeof name === 'string') {
      this.dispatchEvent(new CustomEvent(name, {
        detail,
        bubbles: true,
        cancelable: true,
        composed: true
      }))
    }
  }

  // detect safari, since safari can not send cryptoKey and ReadableStream to webWorker nor back... so we deactivate webWorker for all safari
  isSafariMacIos () {
    if (this._isSafariMacIos) return this._isSafariMacIos
    const userAgent = navigator.userAgent
    const isSafari = /Safari/.test(userAgent) && !/Chrome|Chromium|Edg|OPR|Firefox/.test(userAgent)
    const isMac = /Macintosh/.test(userAgent)
    const isIOS = /iPhone|iPad|iPod/.test(userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1) // iPadOS
    return (this._isSafariMacIos = isSafari || isMac || isIOS)
  }
}
