async function sync() {
  const r = await fetch('https://api.example.test/api/v2/profile');
  return r.json();
}
