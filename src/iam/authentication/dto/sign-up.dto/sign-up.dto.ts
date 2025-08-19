import { IsEmail, MinLength } from "class-validator";

export class SignUpDto {

    @IsEmail()
    email: String;

    @MinLength(6)
    password: String;
}
