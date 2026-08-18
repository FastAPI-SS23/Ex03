"""
Phần A. Báo cáo phân tích và thiết kế

A1. Phân tích Input/Output
| API | Input | Kiểu dữ liệu | Output thành công | Trường hợp lỗi |
|---|---|---|---|---|
| POST /auth/login | username, password | form-data | JWT access token | 401, 403 |
| GET /users/me | token | header | Thông tin user | 401, 403 |
| GET /resources | token | header | Danh sách tài nguyên | 401, 403 |
| GET /resources/{id} | token, id | header, path | Chi tiết tài nguyên | 401, 403, 404 |
| POST /resources | token, title, desc, url | header, json | Tài nguyên mới | 401, 403 |
| PATCH /resources/{id}/publish | token, id | header, path | Trạng thái cập nhật | 401, 403, 404 |
| DELETE /resources/{id} | token, id | header, path | Thông báo xóa | 401, 403, 404 |
| GET /health | không có | không có | {"status": "ok"} | không có |

A2. Đề xuất giải pháp
- Quản lý JWT: Sử dụng thư viện `PyJWT` để tạo mã thông báo với payload bao gồm `sub` (username), `role`, và `exp` (thời gian hết hạn). 
- Phân giải Current User: Viết dependency `get_current_user` để giải mã JWT, bắt lỗi hết hạn/sai chữ ký. Quan trọng nhất là lấy `sub` truy vấn lại vào hệ thống (database mock) để lấy trạng thái mới nhất, chặn bẫy tài khoản bị khóa sau khi cấp token hoặc bị sửa đổi role.
- Phân quyền (RBAC): Viết dependency `require_admin` kế thừa từ `get_current_user`, kiểm tra role trong database để cấp quyền, tránh bẫy fake role trong JWT payload.
- Middleware: Triển khai Base HTTP Middleware. Tạo `uuid4` cho request, đo thời gian thực thi, gán vào header `X-Request-ID` và `X-Process-Time`, sau đó dùng thư viện `logging` để ghi log. Việc này không chặn CORS Preflight hay endpoint /health vì phần xác thực đã được tách ra bằng Depends() cho từng endpoint.
- Phân giải tài nguyên: Dùng logic chặn user thông thường xem/tìm các resource có `is_published=False` bằng cách trả về 404.

A3. Thiết kế các bước
1. Khởi tạo ứng dụng FastAPI và cấu hình Logging cơ bản.
2. Thiết lập CORSMiddleware giới hạn 2 domains theo yêu cầu.
3. Tạo HTTP Middleware tuỳ chỉnh xử lý ghi log, request id và đo thời gian.
4. Xây dựng Mock Database (dạng dictionary) cho Users và Resources.
5. Xây dựng bộ Dependency bảo mật (`oauth2_scheme`, `get_current_user`, `require_admin`).
6. Triển khai các API endpoints yêu cầu, ánh xạ Pydantic Models để validate dữ liệu đầu vào.
"""

import time
import uuid
import logging
from datetime import datetime, timedelta
from typing import List, Optional

from fastapi import FastAPI, Depends, HTTPException, status, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel
import jwt

SECRET_KEY = "super-secret-jwt-key"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://localhost:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.middleware("http")
async def log_requests_middleware(request: Request, call_next):
    request_id = str(uuid.uuid4())
    start_time = time.time()

    response = await call_next(request)

    process_time = time.time() - start_time
    response.headers["X-Request-ID"] = request_id
    response.headers["X-Process-Time"] = str(process_time)

    logger.info(
        f"Request ID: {request_id} | "
        f"Method: {request.method} | "
        f"Path: {request.url.path} | "
        f"Status: {response.status_code} | "
        f"Time: {process_time:.4f}s"
    )
    return response

users_db = {
    "admin01": {"username": "admin01", "password": "123456", "role": "admin", "is_active": True},
    "student01": {"username": "student01", "password": "123456", "role": "user", "is_active": True},
    "student02": {"username": "student02", "password": "123456", "role": "user", "is_active": False},
}

resources_db = {
    1: {
        "id": 1,
        "title": "JWT Authorization",
        "description": "Tài liệu hướng dẫn giải mã JWT",
        "url": "https://example.com/jwt.pdf",
        "is_published": True,
        "created_by": "admin01"
    },
    2: {
        "id": 2,
        "title": "FastAPI Middleware",
        "description": "Tài liệu chưa xuất bản",
        "url": "https://example.com/middleware.pdf",
        "is_published": False,
        "created_by": "admin01"
    }
}
resource_id_counter = 2

class ResourceCreate(BaseModel):
    title: str
    description: str
    url: str

class ResourceOut(BaseModel):
    id: int
    title: str
    description: str
    url: str
    is_published: bool
    created_by: str

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=15)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def get_current_user(token: str = Depends(oauth2_scheme)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Could not validate credentials",
            )
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired",
        )
    except jwt.PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token",
        )

    user = users_db.get(username)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
        )
    if not user.get("is_active"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Inactive user",
        )
    return user

def require_admin(current_user: dict = Depends(get_current_user)):
    if current_user.get("role") != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not enough permissions",
        )
    return current_user

@app.get("/health")
def health_check():
    return {"status": "ok"}

@app.post("/auth/login")
def login_for_access_token(form_data: OAuth2PasswordRequestForm = Depends()):
    user = users_db.get(form_data.username)
    if not user or user["password"] != form_data.password:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
        )
    if not user["is_active"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Inactive user",
        )

    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": user["username"], "role": user["role"]},
        expires_delta=access_token_expires
    )
    return {"access_token": access_token, "token_type": "bearer"}

@app.get("/users/me")
def read_users_me(current_user: dict = Depends(get_current_user)):
    return {
        "username": current_user["username"],
        "role": current_user["role"],
        "is_active": current_user["is_active"]
    }

@app.get("/resources", response_model=List[ResourceOut])
def read_resources(current_user: dict = Depends(get_current_user)):
    if current_user["role"] == "admin":
        return list(resources_db.values())
    
    return [res for res in resources_db.values() if res["is_published"]]

@app.get("/resources/{resource_id}", response_model=ResourceOut)
def read_resource(resource_id: int, current_user: dict = Depends(get_current_user)):
    resource = resources_db.get(resource_id)
    if not resource:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Resource not found",
        )
        
    if current_user["role"] != "admin" and not resource["is_published"]:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Resource not found",
        )
        
    return resource

@app.post("/resources", response_model=ResourceOut)
def create_resource(resource_in: ResourceCreate, current_user: dict = Depends(require_admin)):
    global resource_id_counter
    resource_id_counter += 1
    new_resource = {
        "id": resource_id_counter,
        "title": resource_in.title,
        "description": resource_in.description,
        "url": resource_in.url,
        "is_published": False,
        "created_by": current_user["username"]
    }
    resources_db[resource_id_counter] = new_resource
    return new_resource

@app.patch("/resources/{resource_id}/publish", response_model=ResourceOut)
def publish_resource(resource_id: int, current_user: dict = Depends(require_admin)):
    resource = resources_db.get(resource_id)
    if not resource:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Resource not found",
        )
    resource["is_published"] = True
    return resource

@app.delete("/resources/{resource_id}")
def delete_resource(resource_id: int, current_user: dict = Depends(require_admin)):
    if resource_id not in resources_db:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Resource not found",
        )
    del resources_db[resource_id]
    return {"message": "Resource deleted successfully"}