# jwt-practice

## APIs
POST /login      -> returns JWT  
GET  /profile    -> requires valid JWT  
GET  /admin      -> requires valid JWT + admin role  
GET  /debug      -> decodes token without verifying, for learning only  

## Examples
### Log in as Alice
```
curl -X POST http://127.0.0.1:5000/login \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"password123"}'
```

Get profile 
```
curl http://127.0.0.1:5000/profile \
  -H "Authorization: Bearer PASTE_TOKEN_HERE"
```
### Log in as Bob, who is an admin
```
curl -X POST http://127.0.0.1:5000/login \
  -H "Content-Type: application/json" \
  -d '{"username":"bob","password":"password123"}'
```
try admin route
```
curl http://127.0.0.1:5000/admin \
  -H "Authorization: Bearer PASTE_BOB_TOKEN_HERE"
```