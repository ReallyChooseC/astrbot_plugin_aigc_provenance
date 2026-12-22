(() => {
  try {
    Object.defineProperties(navigator, {
      webdriver: { value: false, configurable: true },
      maxTouchPoints: { value: 0, configurable: true }
    });
    return true;
  } catch (why) {
    return false;
  }
})()
