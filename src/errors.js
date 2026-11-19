'use strict';

const ERRORS = {
  E_TYPE: 1,
  E_SIZE: 2,
  E_PROGRESS: 3,
  E_VERIFY: 4,
};

function makeError(code, message) {
  if (typeof code === 'string') {
    code = ERRORS[code];
  }
  if (typeof code !== 'number' || !Object.values(ERRORS).includes(code)) {
    throw new Error('Invalid error code');
  }
  const err = new Error(message);
  err.code = code;
  return err;
}

module.exports = {
  E_TYPE: ERRORS.E_TYPE,
  E_SIZE: ERRORS.E_SIZE,
  E_PROGRESS: ERRORS.E_PROGRESS,
  E_VERIFY: ERRORS.E_VERIFY,
  makeError,
};