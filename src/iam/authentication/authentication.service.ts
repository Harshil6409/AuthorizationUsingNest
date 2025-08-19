import { ConflictException, Inject, Injectable, UnauthorizedException } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { User } from '../../users/entities/user.entity';
import { Repository } from 'typeorm';
import { HashingService } from '../hashing/hashing.service';
import { SignUpDto } from './dto/sign-up.dto/sign-up.dto';
import { SignInDto } from './dto/sign-in.dto/sign-in.dto';
import { JwtService } from '@nestjs/jwt';
import jwtConfig from '../config/jwt.config';
import { ConfigType } from '@nestjs/config';
import { ActiveUserData } from '../interface/active-user-data.interface';
import { InvalidRefreshTokenIdError, RefreshTokenIdsStorage } from './refresh-token-ids.storage/refresh-token-ids.storage';
import { randomUUID } from 'crypto';

@Injectable()
export class AuthenticationService {
    constructor(
        @InjectRepository(User)
        private readonly userRepository: Repository<User>,
        private readonly hashingService: HashingService,
        private readonly jwtService: JwtService,
        @Inject(jwtConfig.KEY)
        private readonly jwtConfiguration: ConfigType<typeof jwtConfig>,
        private readonly refreshTokenIdsStorage: RefreshTokenIdsStorage,
    ) {}

    async signUp(signUpDto: SignUpDto){
        try{
            const user = new User();
            user.email = String(signUpDto.email);
            user.password = await this.hashingService.hash(String(signUpDto.password));

            await this.userRepository.save(user);
        }catch(err){
            const pgUniqueViolationErrorCode = '23505';
            if(err.code == pgUniqueViolationErrorCode){
                throw new ConflictException();
            }
            throw err;
        }
    }

    async signIn(SignInDto: SignInDto) {
        const user = await this.userRepository.findOneBy({
                email: SignInDto.email,
        });

        if (!user) {
            throw new UnauthorizedException('User not found');
        }

        const isEqual = await this.hashingService.compare(
            String(SignInDto.password),
            user.password,
        );

        if (!isEqual) {
            throw new UnauthorizedException('Invalid password');
        }

        return await this.generateTokens(user); 
    }

    async generateTokens(user: User) {
        const refreshTokenId = randomUUID();
        const { accessToken, refreshToken } = await Promise.all([
            this.signToken<Partial<ActiveUserData>>(
                user.id,
                this.jwtConfiguration.accessTokenTtl,
                {email: user.email},
            ),
            this.signToken(user.id, this.jwtConfiguration.refreshTokenTtl, {
                refreshTokenId,
            }),
        ]);
        await this.refreshTokenIdsStorage.insert(user.id, refreshTokenId);
        return {
            accessToken,
            refreshToken,
        };
    }

    async refreshTokens(refreshToken: string, userId: number) {
        try{
            const {sub, refreshTokenId} = await this.jwtService.verifyAsync<Pick<ActiveUserData, 'sub'>>(
                refreshTokenDto.refreshToken, {
                    secret: this.jwtConfiguration.secret,
                    audience: this.jwtConfiguration.audience,
                    issuer: this.jwtConfiguration.issuer,
                });
            const user = await this.userRepository.findOneByOrFail({
                id : sub,
            });

            const isValid = await this.refreshTokenIdsStorage.validate(
                user.id,
                refreshTokenId,
            );
            if(isValid){
                await this.refreshTokenIdsStorage.invalidate(user.id);
            }else{
                throw new Error('Refresh Token is invalid');
            }
            return this.generateTokens(user);
        }catch(err){
            if(err instanceof InvalidRefreshTokenIdError) {
                throw new UnauthorizedException('Access Denied');
            }
            throw new UnauthorizedException();
        }

    }

    private async signToken<T extends object>(
        userId: number,
        expiresIn: number,
        payload: T,
    ): Promise<string> {
        return this.jwtService.signAsync(
            {
                sub: userId,
                ...payload,
            },
            {
                secret: this.jwtConfiguration.secret,
                audience: this.jwtConfiguration.audience,
                issuer: this.jwtConfiguration.issuer,
                expiresIn,
            },
        );
    }
}
