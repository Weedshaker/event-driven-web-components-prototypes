// @ts-check

import { WebWorker } from '../WebWorker.js'

/* global localStorage */
/* global sessionStorage */

/** @typedef { WindowLocalStorage | WindowSessionStorage | any } STORAGE */
/** @typedef { STORAGE } STORAGE_TYPE_INTERFACE */
const STORAGE_TYPE = {
  localStorage,
  sessionStorage,
  get default () {
    return this.localStorage
  }
}

/**
 * As a controller, this component becomes a storage manager and organizes events
 *
 * @export
 * @class Storage
 */
export default class Storage extends WebWorker() {
  constructor () {
    super()

    this.oldStorage = new Map()

    // https://developer.mozilla.org/en-US/docs/Web/API/StorageManager/persist
    if (this.hasAttribute('persist') && navigator.storage && typeof navigator.storage.persist === 'function') {
      document.body.addEventListener('click', event => {
        navigator.storage.persist().then(persistent => {
          console.info(persistent
            ? 'NOTE: Storage will not be cleared except by explicit user action'
            : 'NOTE: Storage may be cleared by the UA under storage pressure.'
          )
        })
      }, { once: true })
    }

    /**
     * Listens to the event name/typeArg: 'set'
     *
     * @param {CustomEvent & {detail: { key: string, value: any, storageType?: 'localStorage', resolve: Promise<{ key: string, value: any, message: string, error: boolean }> }} | any} event
     * @param {any} [value=undefined]
     * @param {Storage} [storage=undefined]
     * @return {boolean}
     */
    this.setListener = (event, value, storage) => {
      storage = event.detail?.storageType || storage
      const key = typeof event === 'string'
        ? event
        : event.detail.key
      if (!key.trim()) return this.respond(event.detail?.resolve, undefined, { key: null, value: null, message: 'Key is missing!', error: true }) || false
      if (!value && event.detail?.value) value = event.detail.value
      if (value === undefined) return this.respond(event.detail?.resolve, undefined, { key, value: this.getListener(key, storage), message: 'Value is missing!', error: true }) || false
      try {
        this.oldStorage.set(key, this.getListener(key, storage)) // getListener parses fresh, a clone is a second copy
        this.getStorage(storage).setItem(key, JSON.stringify(value))
        this.respond(event.detail?.resolve, 'storage-data', { key, value, command: 'set', message: 'Success!', error: false })
      } catch (error) {
        return this.respond(event.detail?.resolve, undefined, { key, value: this.getListener(key, storage), message: `Error at setItem, most likely error at JSON.stringify: ${error}`, error: true }) || false
      }
      return true
    }

    // wait for previous merge to finish before running next merge since the web worker is async
    this.queue = []
    /**
    * Listens to the event name/typeArg: 'merge'
    *
    * @param {CustomEvent & {detail: { key: string, value: any, storageType?: 'localStorage', resolve: Promise<{ key: string, value: any, message: string, error: boolean }>, concat?: boolean|'unshift', maxLength: number, uniqueArray: boolean, uniqueMap: boolean }} | any} event
    * @param {any} [value=undefined]
    * @param {Storage} [storage=undefined]
    * @return {Promise<boolean>}
    */
    this.mergeListener = async (event, value, storage) => {
      storage = event.detail?.storageType || storage
      const key = typeof event === 'string'
        ? event
        : event.detail.key
      if (!key.trim()) return this.respond(event.detail?.resolve, undefined, { key: null, value: null, message: 'Key is missing!', error: true }) || false
      if (!value && event.detail?.value) value = event.detail.value
      if (value === undefined) return this.respond(event.detail?.resolve, undefined, { key, value: this.getListener(key, storage), message: 'Value is missing!', error: true }) || false
      const queuePromiseAll = Promise.all(this.queue)
      let queueResolve
      const queuePromise = new Promise(resolve => (queueResolve = resolve))
      this.queue.push(queuePromise)
      try {
        await queuePromiseAll
        const oldValue = this.getListener(key, storage)
        this.oldStorage.set(key, structuredClone(oldValue))
        const newValue = await this.webWorker(Storage.deepMerge, oldValue, value, event.detail?.concat, event.detail?.maxLength, event.detail?.uniqueArray, event.detail?.uniqueMap, event.detail?.arrayFilter?.toString())
        const success = this.setListener(key, newValue, storage)
        this.respond(event.detail?.resolve, 'storage-data', {
          key,
          value: success
            ? newValue
            : oldValue,
          command: 'merge',
          message: success
            ? 'Success!'
            : 'Not undone!',
          error: !success
        })
      } catch (error) {
        return this.respond(event.detail?.resolve, undefined, { key, value: this.getListener(key, storage), message: `Error at mergeItem, most likely error at JSON.stringify: ${error}`, error: true }) || false
      } finally {
        // always release the queue, else one failed merge blocks every later merge
        // @ts-ignore
        queueResolve()
        this.queue.splice(this.queue.indexOf(queuePromise), 1)
      }
      return true
    }

    /**
     * Listens to the event name/typeArg: 'get'
     *
     * @param {CustomEvent & {detail: {key: string, storageType?: 'localStorage', resolve: Promise<{ key: string, value: any, message: string, error: boolean }>}} | any} event
     * @param {Storage} [storage=undefined]
     * @return {any}
     */
    this.getListener = (event, storage) => {
      storage = event.detail?.storageType || storage
      let value = null
      const key = typeof event === 'string'
        ? event
        : event.detail.key
      if (!key.trim()) return this.respond(event.detail?.resolve, undefined, { key: null, value: null, message: 'Key is missing!', error: true }) || value
      try {
        const found = this.getStorage(storage).hasOwnProperty(key) // eslint-disable-line
        this.respond(event.detail?.resolve, 'storage-data', {
          key,
          value: (value = JSON.parse(this.getStorage(storage).getItem(key) || '{}')),
          command: 'get',
          message: found
            ? 'Success!'
            : 'Item not found!',
          error: !found
        })
      } catch (error) {
        this.respond(event.detail?.resolve, undefined, { key, value: null, message: `Error at getItem, most likely error at JSON.parse: ${error}`, error: true })
      }
      return value
    }

    /**
     * Listens to the event name/typeArg: 'remove'
     *
     * @param {CustomEvent & {detail: {key: string, storageType?: 'localStorage', resolve: Promise<{ key: string, value: any, message: string, error: boolean }>}} | any} event
     * @param {Storage} [storage=undefined]
     * @return {void}
     */
    this.removeListener = (event, storage) => {
      storage = event.detail?.storageType || storage
      const key = typeof event === 'string'
        ? event
        : event.detail.key
      if (!key.trim()) return this.respond(event.detail?.resolve, undefined, { key: null, value: null, message: 'Key is missing!', error: true })
      try {
        this.oldStorage.set(key, this.getListener(key, storage))
        this.getStorage(storage).removeItem(key)
        this.respond(event.detail?.resolve, 'storage-data', {
          key,
          value: null,
          command: 'remove',
          message: 'Success!',
          error: false
        })
      } catch (error) {
        this.respond(event.detail?.resolve, undefined, { key, value: null, message: `Error at removeItem: ${error}`, error: true })
      }
    }

    /**
     * Listens to the event name/typeArg: 'undo'
     *
     * @param {CustomEvent & {detail: {key: string, storageType?: 'localStorage', resolve: Promise<{ key: string, value: any, message: string, error: boolean }>}} | any} event
     * @return {void}
     */
    this.undoListener = event => {
      if (!event.detail.key.trim()) return this.respond(event.detail.resolve, undefined, { key: null, value: null, message: 'Key is missing!', error: true })
      const oldValue = this.oldStorage.get(event.detail.key)
      if (oldValue) {
        try {
          const actualValue = this.getListener(event.detail.key, event.detail?.storageType)
          this.removeListener(event.detail.key, event.detail.storage)
          const success = this.setListener(event.detail.key, oldValue, event.detail.storage)
          this.respond(event.detail.resolve, 'storage-data', {
            key: event.detail.key,
            value: success
              ? oldValue
              : this.getListener(event.detail.key, event.detail.storageType),
            command: 'undo',
            message: success
              ? 'Success!'
              : 'Not undone!',
            error: !success
          })
          this.oldStorage.set(event.detail.key, actualValue)
        } catch (error) {
          this.respond(event.detail.resolve, undefined, { key: event.detail.key, value: this.getListener(event.detail.key, event.detail.storageType), message: `Error at undo: ${error}`, error: true })
        }
      } else {
        this.respond(event.detail.resolve, undefined, { key: event.detail.key, value: this.getListener(event.detail.key, event.detail.storageType), message: 'No old value to undo!', error: true })
      }
    }

    /**
    * Listens to the event name/typeArg: 'storage-deep-merge' and does not merge and save to storage analog this.mergeListener but simply returns the result of deepMerge
    *
    * @param {CustomEvent & {detail: { target: any, source: any, resolve: Promise<{ key: string, value: any, message: string, error: boolean }>, concat?: boolean|'unshift', maxLength: number, uniqueArray: boolean, uniqueMap: boolean }} | any} event
    * @return {Promise<void>}
    */
    this.deepMergeListener = async event => {
      try {
        this.respond(event.detail.resolve, undefined, { value: await this.webWorker(Storage.deepMerge, event.detail.target, event.detail.source, event.detail.concat, event.detail.maxLength, event.detail.uniqueArray, event.detail.uniqueMap, event.detail.arrayFilter?.toString()) })
      } catch (error) {
        // always answer, else the caller waits forever
        this.respond(event.detail.resolve, undefined, { value: event.detail.target, message: `Error at deepMerge: ${error}`, error: true })
      }
    }
  }

  connectedCallback () {
    this.addEventListener(this.getAttribute('storage-set') || 'storage-set', this.setListener)
    this.addEventListener(this.getAttribute('storage-merge') || 'storage-merge', this.mergeListener)
    this.addEventListener(this.getAttribute('storage-get') || 'storage-get', this.getListener)
    this.addEventListener(this.getAttribute('storage-remove') || 'storage-remove', this.removeListener)
    this.addEventListener(this.getAttribute('storage-undo') || 'storage-undo', this.undoListener)
    this.addEventListener(this.getAttribute('storage-deep-merge') || 'storage-deep-merge', this.deepMergeListener)
  }

  disconnectedCallback () {
    this.removeEventListener(this.getAttribute('storage-set') || 'storage-set', this.setListener)
    this.removeEventListener(this.getAttribute('storage-merge') || 'storage-merge', this.mergeListener)
    this.removeEventListener(this.getAttribute('storage-get') || 'storage-get', this.getListener)
    this.removeEventListener(this.getAttribute('storage-remove') || 'storage-remove', this.removeListener)
    this.removeEventListener(this.getAttribute('storage-undo') || 'storage-undo', this.undoListener)
    this.removeEventListener(this.getAttribute('storage-deep-merge') || 'storage-deep-merge', this.deepMergeListener)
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

  /**
   * @param {'localStorage' | 'sessionStorage' | any} [type=undefined]
   * @return {STORAGE}
   */
  getStorage (type = undefined) {
    return STORAGE_TYPE[type] || STORAGE_TYPE[this.getAttribute('storage-type')] || STORAGE_TYPE.default
  }

  /**
   * Merge two Objects
   * Source overwrites target and also dictates if it is an Array or Object
   * source Object merge with target Array sets the position of target Array number as key in Object
   * source Array merge with target Object takes the Object keys and pushes them in order to the array (makes it backwards compatible with source Object merge with target Array)
   * concat for Arrays insert all values from target
   *
   * @static
   * @param {any} target
   * @param {any} source
   * @param {boolean|'unshift'} [concat=true]
   * @param {false | number} [maxLength = false]
   * @param {boolean} [uniqueArray = false]
   * @param {boolean} [uniqueMap = false]
   * @param {(element: any, index: number, array: any[]) => boolean} [arrayFilter = undefined]
   * @return {any}
   */
  static deepMerge (target, source, concat = true, maxLength = false, uniqueArray = false, uniqueMap = false, arrayFilter = undefined) {
    if (typeof target !== 'object' || typeof source !== 'object') return structuredClone(source === undefined ? target : source)
    let result
    if (Array.isArray(source)) {
      if (concat) {
        result = concat === 'unshift'
          ? [...source, ...(Array.isArray(target) ? target : Object.values(target))]
          : [...(Array.isArray(target) ? target : Object.values(target)), ...source]
      } else {
        result = []
        for (let i = 0; i < Math.max(target.length || Object.keys(target).length || 0, source.length || 0); i++) {
          result.push(Storage.deepMerge(target[i] || target[Object.keys(target)[i]], source[i], concat, maxLength, uniqueArray, uniqueMap, arrayFilter))
        }
      }
      if (uniqueArray) result = Array.from(new Set(result))
      if (uniqueMap && result.every(element => Array.isArray(element) && element.length === 2)) result = Array.from(new Map(result))
      if (arrayFilter) {
        if (typeof arrayFilter === 'string') {
          try {
            arrayFilter = eval(arrayFilter) // eslint-disable-line
          } catch (error) {}
        }
        if (typeof arrayFilter === 'function') result = result.filter(arrayFilter)
      }
      if (maxLength && result.length > maxLength) result.length = maxLength
    } else {
      result = {}
      for (const key of new Set([...Object.keys(target), ...Object.keys(source)])) {
        result[key] = Storage.deepMerge(target[key], source[key], concat, maxLength, uniqueArray, uniqueMap, arrayFilter)
      }
    }
    return result
  }
}
