const params = new URLSearchParams(location.search);
document.getElementById('greeting').innerHTML = 'Hi ' + params.get('name');
document.getElementById('safe').textContent = params.get('name');
