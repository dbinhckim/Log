# Chọn image Node.js (phiên bản Alpine cho nhẹ)
FROM node:16-alpine

# Tạo thư mục làm việc trong container
WORKDIR /app

# Copy package.json và package-lock.json TRƯỚC
# Điều này tận dụng Docker cache, chỉ chạy lại npm install khi 2 file này thay đổi
COPY package*.json ./

# Cài đặt dependencies
RUN npm install
# Nếu bạn cần build (ví dụ: TypeScript), thêm lệnh build ở đây
# RUN npm run build

# Copy toàn bộ code còn lại của backend (bao gồm thư mục src)
COPY ./src ./src
# Hoặc nếu server.js nằm ngoài src: COPY . .

# Mở cổng mà ứng dụng sẽ chạy
EXPOSE 5000

# Lệnh để chạy ứng dụng khi container khởi động
# Đảm bảo đường dẫn đến server.js là đúng
CMD ["node", "src/server.js"]
# Hoặc nếu bạn dùng "start" script trong package.json:
# CMD ["npm", "start"]
