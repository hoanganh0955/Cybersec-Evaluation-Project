FROM php:8.1-apache

RUN docker-php-ext-install mysqli

# CỐ Ý: cho phép upload file lớn hơn mặc định để demo upload webshell dễ dàng
RUN echo "upload_max_filesize = 10M" >> /usr/local/etc/php/conf.d/uploads.ini \
    && echo "post_max_size = 10M" >> /usr/local/etc/php/conf.d/uploads.ini

# Thư mục uploads/ cần cho phép PHP thực thi (đây chính là điều kiện để RCE xảy ra -
# một web server cấu hình đúng chuẩn security hardening sẽ chặn execute ở thư mục này,
# đây là điểm bạn sẽ ghi vào Remediation)
COPY apache-config.conf /etc/apache2/conf-enabled/uploads.conf

RUN a2enmod rewrite
EXPOSE 80
